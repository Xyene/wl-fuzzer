"""Random sway commands inside ctl_allowlist.txt, for the mutator."""
import random

MARKS = ["m1", "m2", "m3", "a", "_", "wlfz_r1", "wlfz_r2"]
WS = ["1", "2", "3", "x", "9", "0", "s1"]
OUTS = ["HEADLESS-1", "HEADLESS-2", "HEADLESS-3", "HEADLESS-9"]
DIRS = ["left", "right", "up", "down"]

# Output modes and scales are limited to what real displays report and what
# users set; ctl_allowlist.txt has the same lists. Modes are grouped by the
# highest refresh rate real panels of that size offer. Sources: VESA DMT and
# CTA-861 timings, plus panels sold with these modes (laptops, tablets, the
# Steam Deck, small TFTs, 21:9/32:9 and 5K-8K monitors). See README.md.
RATES_60 = ["23.976", "24", "25", "29.97", "30", "48", "50", "59.94", "60"]
RATES_120 = RATES_60 + ["72", "75", "85", "90", "100", "119.88", "120"]
RATES_240 = RATES_120 + ["144", "165", "170", "175", "180", "200", "240"]
RATES_360 = RATES_240 + ["280", "300", "360"]
# esports panels: 2560x1440 up to 500 Hz, 1920x1080 up to 540 Hz
RATES_500 = RATES_360 + ["480", "500"]
RATES_540 = RATES_500 + ["540"]
MODES = [  # (modes, refresh rates)
    (["320x240", "480x320", "640x480", "720x480", "720x576", "800x480", "800x600",
      "1024x600", "1024x768", "1152x864", "1280x720", "1280x768", "1280x800",
      "1280x1024", "1360x768", "1366x768", "1440x900", "1600x900", "1600x1200",
      "1680x1050", "720x1440", "800x1280", "1080x1920", "1200x1920", "1600x2560",
      "2160x1440", "2256x1504", "2880x1800", "2880x1920", "3000x2000", "3200x1800",
      "3840x2400", "4096x2160"], RATES_120),
    (["1920x1080"], RATES_540),
    (["2560x1440"], RATES_500),
    (["1920x1200", "2560x1080", "2560x1600", "3440x1440", "3840x1080", "3840x1600",
      "3840x2160", "5120x1440", "5120x2160", "7680x2160"], RATES_240),
    (["5120x2880", "6016x3384", "7680x4320"], RATES_60),
]
# every output's buffers live in /dev/shm (a 3840x2160 one is 32 MiB, an
# 8K one 127 MiB): modes larger than 3840x2160 are allowed but not generated
MAX_GEN_AREA = 3840 * 2160
SCALES = ["0.5", "0.75", "1", "1.25", "1.5", "1.75", "2", "2.25", "2.5", "2.75",
          "3", "3.25", "3.5", "3.75", "4"]


def _area(m):
    w, h = m.split("x")
    return int(w) * int(h)


def _mode(r):
    pool = [(m, rates) for ms, rates in MODES for m in ms if _area(m) <= MAX_GEN_AREA]
    m, rates = r.choice(pool)
    k = r.random()
    if k < 0.4:
        return m
    if k < 0.45:
        return m + "@0Hz"
    rate = r.choice(rates)
    if "." not in rate and r.random() < 0.2:
        rate += ".000"
    return m + "@" + rate + "Hz"


def _num(r, lo=0, hi=9999, edge=(0, 1, 9999)):
    return str(r.choice(edge)) if r.random() < 0.3 else str(r.randint(lo, hi))


def _crit(r):
    keys = [
        lambda: 'con_mark="%s"' % r.choice(MARKS + ["wlfz_r[12]", "(m1|m2)", "wlfz_[a-z0-9]+"]),
        lambda: 'app_id="%s"' % r.choice(["wlfz", ".*", "^w", "x", "wlfz\\.(w0|w1)", "(org\\.)?wlfz\\.[a-z0-9]+", "wlfz\\.w[0-2]"]),
        lambda: 'title="%s"' % r.choice([".*", "wlfz.*", "^$", "a", "(wlfz|foo)+ w[0-9]?", "w(0|1|2)$", "^wlfz\\s?w[0-2]+"]),
        lambda: 'workspace="%s"' % r.choice(WS + ["__focused__"]),
        lambda: 'con_id=%s' % r.choice(["__focused__", str(r.randint(1, 40))]),
        lambda: r.choice(["floating", "tiling", "urgent=latest", "urgent=oldest"]),
        lambda: 'shell="xdg_shell"',
    ]
    for _ in range(8):
        c = "[" + " ".join(r.choice(keys)() for _ in range(r.randint(1, 2))) + "] "
        if len(c) <= 83:
            return c
    return '[app_id="wlfz\\.(w0|w1)"] '


def _units(r):
    return r.choice(["", " px", " ppt"])


# Output hot-unplug: `output NAME unplug` destroys the wlr_output, as the
# DRM backend does when a cable is pulled, and `create_output` plugs one
# back in, so both the destroy and the create paths run. Headless output
# names count up and are never reused (HEADLESS-2 unplugged, the next
# create_output makes HEADLESS-3 or later), so half the unplugs name the
# focused output (`-`, which `focus output` picks) instead of a number.
UNPLUG_OUTS = OUTS + ["HEADLESS-4", "HEADLESS-5", "HEADLESS-6"]


def gen_unplug(r: random.Random) -> str:
    if r.random() < 0.35:
        return "create_output"
    if r.random() < 0.5:
        return "output - unplug"
    return "output %s unplug" % r.choice(UNPLUG_OUTS)


def gen_output_reconfig(r: random.Random) -> str:
    """Realistic output reconfiguration (mode/scale/transform/position/power/unplug)
    used standalone and interleaved with active drags or transactions."""
    k = r.randrange(7)
    if k == 0:
        return gen_unplug(r)
    o = "output " + r.choice(["*", "HEADLESS-1", "HEADLESS-1", "HEADLESS-2"]) + " "
    if k == 1:
        return o + "%s %s%s" % (r.choice(["mode", "mode", "resolution", "res"]),
                                r.choice(["", "--custom "]), _mode(r))
    if k == 2:
        return o + "scale " + r.choice(SCALES)
    if k == 3:
        return o + "transform " + r.choice(
            ["normal", "90", "180", "270", "flipped", "flipped-90", "flipped-180", "flipped-270"]
        ) + r.choice(["", "", " clockwise", " anticlockwise"])
    if k == 4:
        return o + "position %s %s" % (
            r.choice(["", "-"]) + _num(r, 0, 99999, (0, 99999)),
            r.choice(["", "-"]) + _num(r, 0, 99999, (0, 99999)))
    if k == 5:
        return o + r.choice(["enable", "disable", "toggle", "power off", "power on", "dpms toggle"])
    return "create_output"


# Weighted command families in gen(): biased toward high crash-yield paths
# (resize, swap, move, fullscreen/floating/scratchpad, gaps, output reconfig/unplug).
_GEN_WEIGHTS = [
    (0, 2), (1, 2), (2, 3), (3, 3), (4, 3), (5, 2), (6, 2),
    (7, 2), (8, 2), (9, 3), (10, 3), (11, 2), (12, 2), (13, 3),
    (14, 3), (15, 3), (16, 2), (17, 2), (18, 2), (19, 1), (20, 1),
    (21, 2), (22, 3), (23, 1), (24, 1), (25, 2), (26, 2), (27, 2),
    (28, 2), (29, 2), (30, 2), (31, 3), (32, 1), (33, 2), (34, 2),
    (35, 2), (36, 2), (37, 2), (38, 1), (39, 1), (40, 3), (41, 1),
]
_GEN_IDS = [k for k, _ in _GEN_WEIGHTS]
_GEN_WTS = [w for _, w in _GEN_WEIGHTS]


def gen(r: random.Random) -> str:
    c = _crit(r) if r.random() < 0.35 else ""
    t = r.choices(_GEN_IDS, weights=_GEN_WTS, k=1)[0]
    if t == 0:
        return c + "focus " + r.choice(DIRS + ["parent", "child", "next", "prev", "next sibling", "prev sibling", "floating", "tiling", "mode_toggle"])
    if t == 1:
        return c + "focus output " + r.choice(DIRS + OUTS)
    if t == 2:
        return c + "move %s" % r.choice(DIRS) + (" %s%s" % (_num(r), _units(r)) if r.random() < 0.4 else "")
    if t == 3:
        return c + "move %s%sworkspace %s" % (r.choice(["", "container ", "window "]), r.choice(["", "to "]),
            r.choice(["number " + r.choice(WS), r.choice(WS), "next", "prev", "next_on_output", "prev_on_output", "back_and_forth", "current"]))
    if t == 4:
        return c + "move %s%s%s" % (r.choice(["", "container ", "window "]), r.choice(["", "to "]),
            r.choice(["scratchpad", "output " + r.choice(DIRS + OUTS), "mark " + r.choice(MARKS)]))
    if t == 5:
        return c + "move %sposition %s" % (r.choice(["", "absolute "]), r.choice(["center", "cursor", "mouse",
            "%s%s %s%s" % (r.choice(["", "-"]) + _num(r, 0, 99999, (0, 99999)), _units(r), r.choice(["", "-"]) + _num(r, 0, 99999, (0, 99999)), _units(r))]))
    if t == 6:
        return c + "move workspace to %s%s" % (r.choice(["", "output "]), r.choice(DIRS + OUTS))
    if t == 7:
        return c + "layout " + r.choice(["default", "splith", "splitv", "stacking", "tabbed", "toggle", "toggle split", "toggle all",
            "toggle " + " ".join(r.choice(["splith", "splitv", "stacking", "tabbed"]) for _ in range(r.randint(1, 4)))])
    if t == 8:
        return c + r.choice(["splith", "splitv", "splitt", "split h", "split v", "split t", "split toggle", "split none", "split horizontal", "split vertical"])
    if t == 9:
        return c + "fullscreen" + r.choice(["", " enable", " disable", " toggle"]) + r.choice(["", "", " global"])
    if t == 10:
        return c + r.choice(["floating", "sticky"]) + " " + r.choice(["enable", "disable", "toggle"])
    if t == 11:
        if r.random() < 0.35:
            return r.choice(['[con_mark="wlfz_r1"] scratchpad show',
                             '[con_mark="wlfz_r2"] scratchpad show',
                             "scratchpad show"])
        return c + r.choice(["kill", "scratchpad show", "scratchpad show", "nop x"])
    if t == 12:
        if r.random() < 0.6:
            return c + "mark" + "".join(r.sample([" --add", " --replace", " --toggle"], r.randint(0, 2))) + " " + r.choice(MARKS)
        return c + "unmark" + r.choice(["", " " + r.choice(MARKS)])
    if t == 13:
        return c + "swap container with " + r.choice(["mark " + r.choice(MARKS), "con_id %d" % r.randint(1, 40), "id %d" % r.randint(1, 40)])
    if t == 14:
        s = c + "resize %s %s" % (r.choice(["grow", "shrink"]), r.choice(["width", "height"] + DIRS))
        if r.random() < 0.7:
            s += " %s%s" % (_num(r), _units(r))
            if r.random() < 0.3:
                s += " or %s%s" % (_num(r), _units(r))
        return s
    if t == 15:
        s = c + "resize set" + r.choice(["", " width", " height"]) + " %s%s" % (_num(r), _units(r))
        if r.random() < 0.5:
            s += " %s%s%s" % (r.choice(["", "height "]), _num(r), _units(r))
        return s
    if t == 16:
        return c + "border " + r.choice(["none", "normal", "pixel", "csd", "toggle"]) + r.choice(["", " 0", " 1", " 99"])
    if t == 17:
        return c + r.choice(["inhibit_idle " + r.choice(["focus", "fullscreen", "open", "none", "visible"]),
            "opacity " + r.choice(["", "plus ", "minus ", "set "]) + r.choice(["0", "1", ".5", "0.001"]),
            "urgent " + r.choice(["enable", "disable", "allow", "deny"]),
            "title_format " + r.choice(["%title", "%app_id %shell", "(%title)", "x"]),
            "max_render_time " + r.choice(["off", "0", "1", "99"]),
            "allow_tearing " + r.choice(["yes", "no"]),
            "shortcuts_inhibitor " + r.choice(["enable", "disable"])])
    if t in (18, 19):
        return "workspace " + r.choice(["number " + r.choice(WS), r.choice(WS), "next", "prev", "next_on_output", "prev_on_output", "back_and_forth"])
    if t == 20:
        return "rename workspace" + r.choice(["", " " + r.choice(WS)]) + " to " + r.choice(WS)
    if t == 21:
        return "workspace %s %s" % (r.choice(WS), r.choice(["output " + r.choice(OUTS),
            "gaps %s %d" % (r.choice(["inner", "outer", "horizontal", "vertical", "top", "right", "bottom", "left"]), r.choice([0, 1, 5, 999]))]))
    if t == 22:
        return "gaps %s %s %s %d" % (r.choice(["inner", "outer", "horizontal", "vertical", "top", "right", "bottom", "left"]),
            r.choice(["all", "current"]), r.choice(["set", "plus", "minus", "toggle"]), r.choice([0, 1, 5, 50, 999]))
    if t == 23:
        return r.choice(["default_border", "default_floating_border"]) + " " + r.choice(["none", "normal", "pixel"]) + r.choice(["", " 0", " 30"])
    if t == 24:
        return r.choice(["hide_edge_borders " + r.choice(["", "--i3 "]) + r.choice(["none", "vertical", "horizontal", "both", "smart", "smart_no_gaps"]),
            "smart_borders " + r.choice(["on", "off", "no_gaps"]), "smart_gaps " + r.choice(["on", "off", "toggle", "inverse_outer"]),
            "workspace_layout " + r.choice(["default", "stacking", "tabbed"]), "title_align " + r.choice(["left", "center", "right"]),
            "show_marks " + r.choice(["yes", "no"]), "tiling_drag " + r.choice(["enable", "disable", "toggle"]),
            "popup_during_fullscreen " + r.choice(["smart", "ignore", "leave_fullscreen"]),
            "focus_wrapping " + r.choice(["yes", "no", "force", "workspace"]),
            "focus_on_window_activation " + r.choice(["smart", "urgent", "focus", "none"])])
    if t == 25:
        return "%s %s x %s" % (r.choice(["floating_maximum_size", "floating_minimum_size"]),
            r.choice(["-1", "0", "1", "50", "9999"]), r.choice(["-1", "0", "1", "50", "9999"]))
    if t == 26:
        return "create_output"
    if t == 40:
        return gen_unplug(r)
    if t == 41:
        # re-reads the instance's config (Mod+Shift+c): bindings, seats,
        # inputs and outputs are torn down and rebuilt with state live
        return "reload"
    o = "output " + r.choice(["*"] + OUTS) + " "
    if t == 27:
        return o + r.choice(["enable", "disable", "toggle", "dpms on", "dpms off", "dpms toggle", "power on", "power off", "power toggle"])
    if t == 28:
        return o + "transform " + r.choice(["normal", "90", "180", "270", "flipped", "flipped-90", "flipped-180", "flipped-270"]) + r.choice(["", "", " clockwise", " anticlockwise"])
    if t == 29:
        return o + "scale " + r.choice(SCALES)
    if t == 30:
        return o + "position %s%s%s" % (r.choice(["", "-"]) + _num(r, 0, 99999, (0, 99999)), " ", r.choice(["", "-"]) + _num(r, 0, 99999, (0, 99999)))
    if t == 31:
        return o + "%s %s%s" % (r.choice(["mode", "mode", "resolution", "res"]), r.choice(["", "--custom "]), _mode(r))
    if t == 32:
        return o + r.choice(["scale_filter " + r.choice(["linear", "nearest", "smart"]), "adaptive_sync " + r.choice(["on", "off", "toggle"]),
            "subpixel " + r.choice(["rgb", "bgr", "none"]), "render_bit_depth " + r.choice(["6", "8", "10"]),
            "max_render_time " + r.choice(["off", "0", "5"]), "allow_tearing " + r.choice(["yes", "no"])])
    sp = "seat " + r.choice(["*", "seat0", "seat1", "-"]) + " "
    if t == 33:
        return sp + "cursor " + r.choice(["move %d %d" % (r.randint(-99999, 99999), r.randint(-99999, 99999)), "set %s %s" % (_num(r, 0, 99999), _num(r, 0, 99999)),
            "%s %s" % (r.choice(["press", "release"]), r.choice(["button1", "button3", "button4", "button5", "button8", "BTN_LEFT", "BTN_RIGHT", "BTN_MIDDLE", "BTN_SIDE"]))])
    if t == 34:
        return sp + r.choice(["hide_cursor " + r.choice(["0", "1", "99999"]), "hide_cursor when-typing " + r.choice(["enable", "disable"]),
            "shortcuts_inhibitor " + r.choice(["enable", "disable", "activate", "deactivate", "toggle"]),
            "pointer_constraint " + r.choice(["enable", "disable", "escape"]), "keyboard_grouping " + r.choice(["none", "smart"]),
            "xcursor_theme default" + r.choice(["", " 1", " 99"])])
    if t in (35, 36, 37):
        # sequences that commonly reach odd states
        return c + r.choice(["focus parent", "focus child", "layout tabbed", "layout stacking", "floating toggle", "move scratchpad",
            "scratchpad show", "fullscreen toggle global", "sticky toggle", "move to workspace back_and_forth", "split none", "kill"])
    return c + "mark --add " + r.choice(MARKS)


# ---- synth (builds with synth-input.patch): synthetic input devices -------
# One command per ctl op, so whole gestures (tap, drag, swipe, pinch, ...)
# are single commands next to the primitives that leave state held (touch
# hold, button/key press, tool down) for later ops to interleave with.

KEYS = ["KEY_LEFTMETA", "KEY_LEFTSHIFT", "KEY_LEFTCTRL", "KEY_LEFTALT", "KEY_RIGHTALT",
        "KEY_A", "KEY_Q", "KEY_F", "KEY_X", "KEY_1", "KEY_ENTER", "KEY_SPACE", "KEY_ESC",
        "KEY_TAB", "KEY_LEFT", "KEY_RIGHT", "KEY_UP", "KEY_DOWN", "KEY_F1", "KEY_CAPSLOCK",
        "KEY_NUMLOCK", "KEY_MUTE"]
MODS = ["KEY_LEFTMETA", "KEY_LEFTSHIFT", "KEY_LEFTCTRL", "KEY_LEFTALT"]
BTNS = ["BTN_LEFT"] * 4 + ["BTN_RIGHT", "BTN_MIDDLE", "BTN_SIDE", "BTN_EXTRA"]
TOOLS = ["pen"] * 3 + ["eraser", "brush", "pencil", "airbrush", "mouse", "lens", "totem"]
DEVS = ["kbd", "kbd2", "ptr", "ptr2", "touch", "touch2", "tablet", "pad", "lid", "tabletmode"]
# libinput: swipes take 3+ fingers, pinches 2+, holds 1+; touchpads count
# up to 5
MIN_FINGERS = {"swipe": 3, "pinch": 2, "hold": 1}
BOX = ["center", "tl", "tr", "bl", "br", "left", "right", "top", "bottom"]
SIDES = ["left", "right", "top", "bottom"]
CORNERS = ["tl", "tr", "bl", "br"]


def _region(r):
    k = r.random()
    if k < 0.35:
        return ":title"
    if k < 0.55:
        return ":border:" + r.choice(SIDES)
    if k < 0.65:
        return ":corner:" + r.choice(CORNERS)
    if k < 0.8:
        return ":content"
    return r.choice(["", ":center"])


def _idx(r):
    return str(r.choice([0, 0, 1, 1, 2, 3, r.randint(0, 999)]))


def _pos(r):
    k = r.random()
    if k < 0.25:
        return "@focused" + _region(r)
    if k < 0.45:
        return "@view:%s%s" % (_idx(r), _region(r))
    if k < 0.55:
        return "@tab:" + _idx(r) + r.choice(["", "", ":content", _region(r)])
    if k < 0.6:
        return "@con:%s%s" % (_idx(r), _region(r))
    if k < 0.68:
        return "@ws" + r.choice(["", ":" + r.choice(BOX)])
    if k < 0.74:
        return "@output:%s%s" % (_idx(r), r.choice(["", ":" + r.choice(BOX)]))
    if k < 0.8:
        return "@cursor"
    x = r.choice([r.randint(0, 1279), r.randint(0, 3199), r.choice([0, 1, 639, 1279, 1280, 3199])])
    y = r.choice([r.randint(0, 799), r.randint(0, 2159), r.choice([0, 1, 399, 799, 800])])
    if r.random() < 0.05:
        x, y = -r.randint(1, 500), -r.randint(1, 500)
    return "%d %d" % (x, y)


def _pos2(r):
    if r.random() < 0.5:
        return "by %d %d" % (r.choice([0, 5, 12, 40, 150, 400, -12, -40, -150, -400]),
                             r.choice([0, 5, 12, 40, 150, 300, -12, -40, -150, -300]))
    return _pos(r)


def _f(r, lo, hi, nd=2):
    v = r.uniform(lo, hi)
    return ("%.*f" % (nd, v)).rstrip("0").rstrip(".") or "0"


# identifiers of the synth devices, for seat commands
SYNTH_IDS = ["0:0:wlfz_synth_%s_%d" % (k, n) for k in ("kbd", "ptr", "touch") for n in (0, 1)] + \
    ["0:0:wlfz_synth_%s_0" % k for k in ("tablet", "pad", "lid", "tabletmode")]


def gen_synth(r: random.Random) -> str:
    t = r.randrange(41)
    touch = "synth " + r.choice(["touch"] * 5 + ["touch2"]) + " "
    ptr = "synth " + r.choice(["ptr"] * 5 + ["ptr2"]) + " "
    kbd = "synth " + r.choice(["kbd"] * 4 + ["kbd2"]) + " "
    tool = "synth tablet %s " % r.choice(TOOLS)
    if t >= 37:
        # runtime binding setup paired with the synth input that fires it
        from targets.sway import ctlgen_cov
        return ctlgen_cov.gen_bind_trigger(r)
    if t == 35:
        # multi-seat concurrency: drag on seat0 while seat1 holds a button/touch/tool
        return r.choice([
            "synth ptr2 press BTN_LEFT; synth ptr drag BTN_LEFT %s %s; synth ptr2 release BTN_LEFT"
            % (_pos(r), _pos2(r)),
            "synth touch2 down 0 %s; synth ptr drag BTN_LEFT %s %s; synth touch2 up 0"
            % (_pos(r), _pos(r), _pos2(r)),
            "synth ptr press BTN_LEFT; synth ptr2 click BTN_RIGHT %s; synth ptr release BTN_LEFT"
            % _pos(r),
            "%sdown %s; synth ptr2 drag BTN_LEFT %s %s; %sup"
            % (tool, _pos(r), _pos(r), _pos2(r), tool),
            "synth ptr2 press BTN_LEFT; synth touch drag %s %s; synth ptr2 release BTN_LEFT"
            % (_pos(r), _pos2(r)),
        ])
    if t == 36:
        # multi-seat concurrency: binding on seat1's keyboard followed by ctl
        bind_keys = r.choice([
            "KEY_LEFTMETA KEY_F",
            "KEY_LEFTMETA KEY_LEFTSHIFT KEY_SPACE",
            "KEY_LEFTMETA KEY_1",
            "KEY_LEFTMETA KEY_2",
            "KEY_LEFTMETA KEY_LEFT",
            "KEY_LEFTMETA KEY_RIGHT",
            "KEY_LEFTMETA KEY_MINUS",
            "KEY_LEFTMETA KEY_Q",
        ])
        follow = r.choice([
            "focus next", "floating toggle", "layout tabbed", "move scratchpad",
            "workspace 2", "fullscreen toggle", "seat seat1 cursor move 40 20",
        ])
        return "synth kbd2 tap %s; %s" % (bind_keys, follow)
    if t >= 33:
        # start a drag/grab and immediately reconfigure or unplug an output
        start = r.choice([
            "%smove %s; %spress %s" % (ptr, _pos(r), ptr, r.choice(BTNS[:4])),
            "%sdown 0 %s" % (touch, _pos(r)),
            "%sdown %s" % (tool, _pos(r)),
        ])
        return "%s; %s" % (start, gen_output_reconfig(r))
    if t < 3:
        return touch + "tap " + _pos(r)
    if t < 6:
        return touch + "drag %s %s" % (_pos(r), _pos2(r))
    if t == 6:
        return touch + "hold " + _pos(r)
    if t == 7:
        i = r.randint(0, 2)
        return touch + r.choice(["down %d %s" % (i, _pos(r)), "motion %d %s" % (i, _pos(r)),
                                 "up %s" % r.choice([str(i), "all"]), "cancel %s" % r.choice([str(i), "all"])])
    if t < 11:
        return ptr + "drag %s %s %s" % (r.choice(BTNS), _pos(r), _pos2(r))
    if t == 11:
        return ptr + "click %s%s" % (r.choice(BTNS), r.choice(["", " " + _pos(r)]))
    if t == 12:
        return ptr + r.choice(["move ", "warp "]) + _pos(r)
    if t == 13:
        return ptr + r.choice(["press ", "release "]) + r.choice(BTNS)
    if t == 14:
        return ptr + "rel %d %d" % (r.randint(-300, 300), r.randint(-300, 300))
    if t == 15:
        return ptr + "scroll %s %d%s" % (r.choice("vh"), r.choice([-3, -1, 1, 1, 2, 5, -20, 20]),
                                         r.choice(["", " wheel", " finger", " continuous", " tilt"]))
    if t == 16:
        g = r.random()
        if g < 0.4:
            return ptr + "swipe %d %d %d" % (r.choice([3, 3, 4, 4, 5]), r.choice([0, 200, -200, 40]), r.choice([0, 200, -200, 40]))
        if g < 0.7:
            return ptr + "pinch %d %s %s" % (r.choice([2, 2, 3, 4]), r.choice(["0.5", "2", "1", "0.1", "10"]),
                                             r.choice(["0", "90", "-45", "180"]))
        return ptr + "hold %d" % r.choice([1, 3, 3, 4])
    if t == 17:
        kind = r.choice(["swipe", "pinch", "hold"])
        step = r.choice(["begin %d" % r.randint(MIN_FINGERS[kind], 5), "end", "end cancel",
                         "update %d %d" % (r.randint(-50, 50), r.randint(-50, 50))])
        if kind == "pinch" and step.startswith("update"):
            step += " %s %s" % (r.choice(["0.5", "1.5", "1"]), r.choice(["0", "15", "-30"]))
        if kind == "hold" and step.startswith("update"):
            step = "end"
        return ptr + kind + " " + step
    if t < 20:
        ks = r.sample(MODS, r.randint(0, 2)) + [r.choice(KEYS)]
        ks = list(dict.fromkeys(ks))
        return kbd + "tap " + " ".join(ks)
    if t == 20:
        return kbd + r.choice(["press ", "release "]) + r.choice(MODS + KEYS[:8])
    if t < 23:
        return tool + r.choice(["tap " + _pos(r), "drag %s %s" % (_pos(r), _pos2(r))])
    if t == 23:
        return tool + r.choice(["in " + _pos(r), "out", "move " + _pos(r), "down", "down " + _pos(r), "up"])
    if t == 24:
        return tool + r.choice(["button %s %s" % (r.choice(["BTN_STYLUS", "BTN_STYLUS2", "BTN_STYLUS3"]),
                                                    r.choice(["press", "release"])),
                                "pressure " + _f(r, 0, 1), "distance " + _f(r, 0, 1),
                                "tilt %s %s" % (_f(r, -64, 64, 1), _f(r, -64, 64, 1)),
                                "rotation " + _f(r, 0, 359.9, 1), "slider " + _f(r, -1, 1),
                                "wheel " + _f(r, -30, 30, 1)])
    if t == 25:
        # buttons 4-15, ring 1, mode 2 and group 1 exist on the Cintiq 24HD
        # pad (synth add pad cintiq24hd) only
        return "synth pad " + r.choice(["button %d %s" % (r.randint(0, 3) if r.random() < 0.7 else r.randint(0, 15),
                                                          r.choice(["press", "release"])),
                                        "ring %d %s" % (r.choice([0, 0, 1]), r.choice(["-1", _f(r, 0, 359.9, 1)])),
                                        "strip 0 " + r.choice(["-1", _f(r, 0, 1)]),
                                        "mode %d%s" % (r.randint(0, 2), r.choice(["", "", " 0", " 1"]))])
    if t == 26:
        return "synth %s %s" % (r.choice(["lid", "lid", "tabletmode"]), r.choice(["on", "off", "toggle", "toggle"]))
    if t == 27:
        d = r.choice(DEVS)
        if d in ("ptr", "ptr2", "touch", "touch2") and r.random() < 0.3:
            return "synth add %s map %s" % (d, r.choice(OUTS[:2]))
        if d in ("tablet", "pad") and r.random() < 0.4:
            return "synth add %s %s" % (d, r.choice(["intuos", "cintiq24hd", "cintiq24hd"]))
        return "synth add " + d
    if t == 28:
        return "synth %s %s" % (r.choice(["remove", "remove", "unplug"]), r.choice(DEVS + ["all"]))
    if t == 29:
        return "synth reset"
    if t == 30:
        return r.choice(["floating_modifier " + r.choice(["Mod4", "Mod1", "none"]) + r.choice(["", " normal", " inverse"]),
                         "tiling_drag " + r.choice(["enable", "disable"])])
    if t == 32:
        # move a device between seats (seat config persists across programs);
        # rarely attach every device to seat0 or to all seats, next to the
        # devices named for seat1 (multi-seat configs), or all to seat1;
        # or change which seats take the devices no seat names
        if r.random() < 0.1:
            return "seat %s attach *" % r.choice(["seat0", "seat0", "*", "*", "seat1"])
        if r.random() < 0.05:
            return r.choice(["seat seat1 fallback false", "seat seat0 fallback true",
                             "seat * fallback true", "seat seat1 fallback true"])
        return "seat %s attach %s" % (r.choice(["seat1", "seat1", "seat0"]), r.choice(SYNTH_IDS))
    # t == 31: resize / move via decorations, the routes that start seatops
    pre = r.choice([touch + "drag ", ptr + "drag BTN_LEFT ", ptr + "drag BTN_LEFT ", tool + "drag "])
    return pre + r.choice([
        "@focused:border:%s by %d 0" % (r.choice(["left", "right"]), r.choice([-60, 60, 200])),
        "@focused:border:%s by 0 %d" % (r.choice(["top", "bottom"]), r.choice([-60, 60, 200])),
        "@focused:corner:%s by %d %d" % (r.choice(CORNERS), r.choice([-80, 80]), r.choice([-80, 80])),
        "@focused:title by %d %d" % (r.randint(-400, 400), r.randint(-300, 300)),
        "@focused:title " + _pos(r),
        "@view:%s:title @view:%s:%s" % (_idx(r), _idx(r), r.choice(["content", "border:left", "border:top", "center"])),
        "@tab:%s by %d 0" % (_idx(r), r.choice([-300, 300])),
    ])

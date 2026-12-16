"""Per-instance config variants: realistic sway config fragments appended
to the base config (instance.py), so that config-dependent code runs.

A variant names one or more profiles, each with a seed that picks the
profile's values:

    mouse:4021+rules:77+outputs:9

Profiles appear in PROFILES order, joined by "+"; a missing seed means 0.
The text is a pure function of the variant string (for one wl-fuzzer
revision), so a crash's recorded variant gives the same config on replay.

Every profile sets its own options, disjoint from the other profiles and
from the bindings in instance.py, so any combination is valid. Every
command that a binding or rule runs is one the ctl policy allows
(ctl_allowlist.txt): no exec, reload or exit; only the "modes" profile's
bindings change mode, and each of its modes binds Escape to `mode
default`. Values are
those of real configs and hardware: outputs up to 2560x1600 with
refresh rates from the ctl allowlist, the synth devices' identifiers, and
the app_ids/titles the seeds use (wlfz.w0, "wlfz w1", ...).
"""

import os
import random

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURES = os.path.join(HERE, "fixtures")
XKB_FIXTURE = os.path.join(FIXTURES, "us.xkb")
ICC_FIXTURE = os.path.join(FIXTURES, "srgb.icc")
SYNTH = "0:0:wlfz_synth_"
PICK_WEIGHTS = ((1, 25), (2, 30), (3, 25), (4, 20))   # profiles per variant


def _some(r, items, lo, hi=None):
    """lo..hi distinct items of `items`, in their original order."""
    hi = len(items) if hi is None else min(hi, len(items))
    n = r.randint(min(lo, hi), hi)
    keep = set(r.sample(range(len(items)), n))
    return [x for i, x in enumerate(items) if i in keep]


def _maybe(r, p, line):
    return [line] if r.random() < p else []


# -- profiles: fn(Random) -> list of config lines --------------------------

def p_bindings(r):
    """bindsym (keys and mouse buttons, with --release, --locked,
    --whole-window, --border, --exclude-titlebar, --to-code, --no-repeat,
    --inhibited, --input-device, Group), bindcode and bindswitch. Most
    keys are ones ctlgen's synth keyboard presses (META, SHIFT, CTRL, ALT,
    A, Q, F, X, 1, ENTER, SPACE, ESC, TAB, arrows, F1); a few are the
    common vim-style ones that only virtual keyboards reach. The combos
    in instance.py's INPUT_CONFIG are left alone."""
    keys = [
        "bindsym Mod4+1 workspace number 1",
        "bindsym Mod4+Shift+1 move container to workspace number 1",
        "bindsym Mod4+Control+1 move window to workspace number 2",
        "bindsym Mod1+1 workspace number 2",
        "bindsym Mod4+Tab workspace back_and_forth",
        "bindsym Mod1+Tab focus next",
        "bindsym Mod1+Shift+Tab focus prev",
        "bindsym Mod4+Up focus up",
        "bindsym Mod4+Down focus down",
        "bindsym Mod4+Right focus right",
        "bindsym Mod4+Shift+Left move left",
        "bindsym Mod4+Shift+Up move up 30 px",
        "bindsym Mod4+Shift+Down move down",
        "bindsym Mod4+Control+Left workspace prev_on_output",
        "bindsym Mod4+Control+Right workspace next_on_output",
        "bindsym Mod4+Control+Shift+Right move workspace to output right",
        "bindsym Mod4+Mod1+Right focus output right",
        "bindsym Mod4+a focus parent",
        "bindsym Mod4+Shift+a focus child",
        "bindsym Mod4+q kill",
        "bindsym Mod1+F4 kill",
        "bindsym Mod4+space focus mode_toggle",
        "bindsym Mod4+Shift+f fullscreen toggle global",
        "bindsym Mod4+Shift+x sticky toggle",
        "bindsym Mod4+Escape scratchpad show",
        "bindsym Mod4+Shift+Escape move scratchpad",
        "bindsym Mod4+Control+space move position center",
        "bindsym Mod4+F1 layout stacking",
        "bindsym Mod4+Shift+F1 layout tabbed",
        "bindsym Mod4+Control+F1 layout toggle split",
        "bindsym Mod1+Return layout toggle all",
        "bindsym Mod1+Shift+Return splitv",
        "bindsym Mod4+Control+Return splith",
        "bindsym Mod1+q border toggle",
        "bindsym Mod1+Shift+q border pixel 3",
        "bindsym Mod1+x mark --toggle wlfz_m1",
        "bindsym Mod1+Shift+x swap container with mark wlfz_m1",
        "bindsym Mod1+a [con_mark=\"wlfz_m1\"] focus",
        "bindsym Mod4+Control+Up resize grow height 20 px or 5 ppt",
        "bindsym Mod4+Control+Down resize shrink height 20 px or 5 ppt",
        "bindsym Mod4+Mod1+Up gaps inner current plus 5",
        "bindsym Mod4+Mod1+Down gaps inner current minus 5",
        "bindsym Mod4+Mod1+Left opacity minus 0.1",
        "bindsym Mod4+Control+a [app_id=\"wlfz.w1\"] scratchpad show",
        "bindsym Mod4+h focus left",
        "bindsym Mod4+j focus down",
        "bindsym Mod4+l focus right",
        "bindsym Mod4+Shift+h move left",
        "bindsym Mod4+2 workspace number 2",
        "bindsym Mod4+Shift+2 move container to workspace number 2",
        "bindsym Mod4+minus scratchpad show",
        "bindsym Mod4+r resize set 640 480",
    ]
    flagged = [
        "bindsym --release Mod4+Shift+q kill",
        "bindsym --release Mod1+Escape nop wlfz_release_esc",
        "bindsym --no-repeat Mod4+Shift+Tab workspace prev",
        "bindsym --locked XF86AudioRaiseVolume nop wlfz_vol_up",
        "bindsym --locked --release XF86AudioLowerVolume nop wlfz_vol_down",
        "bindsym --inhibited Mod4+Control+Escape seat seat0 shortcuts_inhibitor deactivate",
        "bindsym --to-code Mod4+Control+q kill",
        "bindsym --to-code Mod4+Control+f fullscreen toggle",
        "bindsym --input-device=%skbd_1 Mod4+Return nop wlfz_kbd2_return" % SYNTH,
        "bindsym --input-device=%skbd_1 Mod1+f floating toggle" % SYNTH,
        "bindsym --locked --input-device=%skbd_0 Mod4+Mod1+Escape nop wlfz_locked_dev" % SYNTH,
        "bindsym Group2+Mod4+a layout tabbed",
        "bindsym F1 nop wlfz_f1",
        "bindsym Print nop wlfz_print",
    ]
    mouse = [
        "bindsym button2 kill",
        "bindsym --border button2 floating toggle",
        "bindsym --whole-window button8 workspace back_and_forth",
        "bindsym --whole-window button9 workspace next",
        "bindsym --whole-window Mod4+button4 workspace prev",
        "bindsym --whole-window Mod4+button5 workspace next",
        "bindsym --whole-window Mod4+button6 focus left",
        "bindsym --whole-window Mod4+button7 focus right",
        "bindsym --whole-window --exclude-titlebar Mod1+button3 floating toggle",
        "bindsym --border --exclude-titlebar Mod1+button2 sticky toggle",
        "bindsym --release button3 nop wlfz_rmb_release",
        "bindsym --whole-window Shift+button3 nop wlfz_shift_rmb",
        "bindsym --whole-window --release Control+button2 kill",
        "bindsym --whole-window BTN_FORWARD focus mode_toggle",
        "bindsym --whole-window Mod4+BTN_EXTRA move scratchpad",
    ]
    codes = [
        "bindcode Mod4+10 workspace number 3",          # 1
        "bindcode Mod4+Shift+10 move container to workspace number 3",
        "bindcode Mod4+38 focus parent",                # a
        "bindcode --release 66 nop wlfz_capslock",      # Caps_Lock
        "bindcode Mod1+24 kill",                        # q
        "bindcode --locked 121 nop wlfz_code_mute",     # XF86AudioMute
        "bindcode --whole-window Mod4+274 floating toggle",  # BTN_MIDDLE
    ]
    switches = [
        "bindswitch lid:toggle nop wlfz_lid_toggle",
        "bindswitch --locked --reload lid:on nop wlfz_lid_on_rel",
        "bindswitch --locked --reload lid:off nop wlfz_lid_off_rel",
        "bindswitch --locked --reload tablet:on layout tabbed",
        "bindswitch --reload tablet:off layout default",
    ]
    out = (_some(r, keys, 8, 30) + _some(r, flagged, 2, 8) + _some(r, mouse, 2, 8) +
           _some(r, codes, 1, 4) + _some(r, switches, 1))
    return out


def p_gestures(r):
    """bindgesture swipe/pinch/hold with finger counts, directions,
    --exact and --input-device (none of instance.py's GESTURE_CONFIG
    keys)."""
    g = [
        "bindgesture swipe:right workspace prev",
        "bindgesture swipe:left workspace next",
        "bindgesture swipe:3:up focus up",
        "bindgesture swipe:3:down focus down",
        "bindgesture swipe:4:left move left",
        "bindgesture swipe:4:right move right",
        "bindgesture swipe:4:down scratchpad show",
        "bindgesture swipe:5:up+right fullscreen toggle",
        "bindgesture --exact swipe:3:up+left move workspace to output left",
        "bindgesture pinch:inward+up move up",
        "bindgesture pinch:inward+down move down",
        "bindgesture pinch:outward fullscreen toggle",
        "bindgesture pinch:4:inward floating toggle",
        "bindgesture pinch:2:clockwise layout toggle split",
        "bindgesture --exact pinch:2:inward+counterclockwise layout tabbed",
        "bindgesture pinch:3:outward+up+right resize grow width 50 px",
        "bindgesture hold nop wlfz_hold_any",
        "bindgesture hold:1 focus mode_toggle",
        "bindgesture hold:4 sticky toggle",
        "bindgesture --input-device=%sptr_1 swipe:3:right workspace next_on_output" % SYNTH,
        "bindgesture --input-device=%sptr_0 hold:2 nop wlfz_hold2_ptr0" % SYNTH,
    ]
    return _some(r, g, 4)


def p_mouse(r):
    """Mouse and focus behaviour."""
    fm = r.choice(["Mod4 normal"] * 4 + ["Mod4 inverse"] * 2 + ["Mod1 normal", "Mod1 inverse",
                                                                 "none"])
    lines = ["floating_modifier " + fm,
             "focus_follows_mouse " + r.choice(["yes", "yes", "no", "always"]),
             "mouse_warping " + r.choice(["output", "container", "container", "none"]),
             "focus_wrapping " + r.choice(["yes", "no", "force", "workspace"]),
             "focus_on_window_activation " + r.choice(["smart", "urgent", "focus", "none"]),
             "tiling_drag " + r.choice(["enable", "enable", "enable", "disable"]),
             "tiling_drag_threshold " + r.choice(["0", "5", "9", "20", "50"])]
    return [lines[0]] + _some(r, lines[1:], 3)


def p_layout(r):
    """Layout defaults, gaps, borders and title bars."""
    border = lambda: r.choice(["none", "normal", "normal 1", "normal 3", "pixel 1",
                               "pixel 2", "pixel 5"])  # noqa: E731
    lines = [
        "workspace_layout " + r.choice(["default", "default", "stacking", "tabbed"]),
        "default_orientation " + r.choice(["horizontal", "vertical", "auto"]),
        "smart_gaps " + r.choice(["on", "off", "inverse_outer"]),
        "gaps inner %d" % r.choice([0, 4, 5, 8, 10, 20]),
        "gaps outer %d" % r.choice([-4, 0, 2, 5, 10]),
        "gaps %s %d" % (r.choice(["horizontal", "vertical", "top", "bottom", "left", "right"]),
                        r.choice([0, 5, 15, 30])),
        "smart_borders " + r.choice(["on", "off", "no_gaps"]),
        "hide_edge_borders %s%s" % (r.choice(["", "--i3 "]),
                                    r.choice(["none", "vertical", "horizontal", "both",
                                              "smart", "smart_no_gaps"])),
        "default_border " + border(),
        "default_floating_border " + border(),
        "titlebar_padding %s" % (pad := r.choice(["5 1", "1", "10 4", "2 2"])),
        # sway rejects a border thicker than the vertical padding
        "titlebar_border_thickness %d" % min(r.choice([0, 1, 2]), int(pad.split()[-1])),
        "title_align " + r.choice(["left", "center", "right"]),
        "popup_during_fullscreen " + r.choice(["smart", "ignore", "leave_fullscreen"]),
        "show_marks " + r.choice(["yes", "no"]),
        "font pango:%s" % r.choice(["monospace 10", "sans 8", "DejaVu Sans Mono 12",
                                    "serif bold 14"]),
        "floating_minimum_size %s" % r.choice(["75 x 50", "200 x 150"]),
        "floating_maximum_size %s" % r.choice(["1024 x 768", "0 x 0", "-1 x -1"]),
        "force_display_urgency_hint %d ms" % r.choice([0, 500, 1000]),
        "client.focused #4c7899 #285577 #ffffff #2e9ef4 #285577",
        "client.focused_inactive #333333 #5f676a #ffffff #484e50 #5f676a",
        "client.unfocused #333333 #222222 #888888 #292d2e #222222",
        "client.urgent #2f343a #900000 #ffffff #900000 #900000",
        "client.focused_tab_title #333333 #5f676a #ffffff",
    ]
    return _some(r, lines, 5)


def _chained_for_window(r, n):
    """Chained `for_window` rule targeting `wlfz.wN`: floats, resizes to a
    realistic px or ppt size within the output, and optionally moves, marks
    `wlfz_rN` and moves to the scratchpad."""
    if r.random() < 0.6:
        w, h = r.choice([(80, 70), (80, 70), (75, 60), (60, 50), (50, 50),
                         (40, 60), (90, 80), (70, 70), (30, 40), (25, 35)])
        size = "%d ppt %d ppt" % (w, h)
    else:
        w = r.choice([320, 400, 480, 600, 640, 800, 960, 1024])
        h = r.choice([240, 300, 360, 400, 480, 560, 600])
        size = "%d px %d px" % (w, h) if r.random() < 0.7 else "%d %d" % (w, h)
    parts = ["floating enable", "resize set " + size]
    if r.random() < 0.5:
        parts.append(r.choice(["move position center",
                               "move position 10 ppt -6 px",
                               "move position 10 ppt 10 ppt",
                               "move position 40 px 40 px"]))
    if r.random() < 0.35:
        parts.append(r.choice(["border pixel 2", "opacity 0.9", "sticky enable"]))
    scratch = r.random() < 0.6
    if r.random() < (0.75 if scratch else 0.4):
        parts.append("mark wlfz_r%d" % n)
    if scratch:
        parts.append("move scratchpad")
    return 'for_window [app_id="wlfz.w%d"] %s' % (n, ", ".join(parts))


def p_rules(r):
    """for_window, assign and no_focus rules on the seeds' app_ids and
    titles (wlfz.w0 .. wlfz.w2, "wlfz w0" ..), workspace-to-output
    assignments and workspace_auto_back_and_forth. The rules that move or
    float windows target w1/w2 only, so that most seeds' main window
    (w0) stays where they expect it."""
    rules = [
        'for_window [app_id="wlfz.w1"] floating enable',
        'for_window [app_id="wlfz.w2"] move container to workspace number 2',
        'for_window [app_id="wlfz.w2"] mark --add wlfz_w2',
        'for_window [title="w1$"] border pixel 1',
        'for_window [app_id=".*"] border pixel 2',
        'for_window [app_id="^wlfz"] title_format %title (%app_id)',
        'for_window [floating] border normal 2',
        'for_window [floating] move position center',
        'for_window [floating app_id="wlfz.w1"] resize set 400 300',
        'for_window [tiling] inhibit_idle focus',
        'for_window [con_mark="wlfz_m1"] opacity 0.8',
        'for_window [shell="xdg_shell" title="wlfz w2"] sticky enable',
        'for_window [app_id="wlfz.w1" title="wlfz w1"] mark --add wlfz_m1',
        'for_window [urgent="latest"] focus',
        'for_window [workspace="2"] layout tabbed',
        'for_window [title="(?i)WLFZ W2"] move scratchpad',
        'for_window [app_id="wlfz.renamed"] fullscreen enable',
        'assign [app_id="wlfz.w2"] workspace 3',
        'assign [title="wlfz w1"] number 4',
        'assign [app_id="wlfz.b"] output HEADLESS-2',
        'assign [app_id="wlfz.a"] workspace 2',
        'no_focus [app_id="wlfz.w1"]',
        'no_focus [title="wlfz w2"]',
        "workspace 1 output HEADLESS-1",
        "workspace 2 output HEADLESS-2 HEADLESS-1",
        "workspace 3 output HEADLESS-3",
        "workspace 2 gaps inner 12",
        "workspace 3 gaps outer 6",
        "workspace_auto_back_and_forth yes",
    ]
    out = _some(r, rules, 4, 14)
    # Chained floating+resize rules (appended last so earlier border/resize
    # rules do not override their target size); drop an earlier scratchpad
    # rule on w2 when a chained w2 rule is emitted so ppt resize can run.
    targets = _some(r, [1, 2], 1, 2)
    if 2 in targets:
        out = [ln for ln in out if ln != 'for_window [title="(?i)WLFZ W2"] move scratchpad']
    out += [_chained_for_window(r, n) for n in targets]
    return out


def p_input(r):
    """input config for the synth devices' types and identifiers:
    touchscreen and tablet mapping, pointer acceleration and scrolling,
    keyboard layout and repeat. Touchpad lines are typical of real
    configs (they apply to libinput devices only)."""
    out = r.choice(["HEADLESS-1", "HEADLESS-1", "HEADLESS-2"])
    tablet = r.choice(["map_to_output " + out,
                       "map_to_region %s" % r.choice(["0 0 1280 800", "640 0 640 400",
                                                      "0 0 1920 1080"])])
    lines = [
        "input type:touch map_to_output " + out,
        "input type:touch calibration_matrix %s" % r.choice(
            ["0 -1 1 1 0 0", "-1 0 1 0 -1 1", "1 0 0 0 1 0"]),
        "input type:tablet_tool " + tablet,
        "input type:tablet_tool map_from_region %s" % r.choice(
            ["0.0x0.0 0.5x0.5", "0.1x0.1 0.9x0.9"]),
        "input type:tablet_tool tool_mode %s %s" % (r.choice(["*", "pen", "eraser", "pencil"]),
                                                    r.choice(["absolute", "relative"])),
        "input type:pointer accel_profile " + r.choice(["flat", "adaptive"]),
        "input type:pointer pointer_accel %s" % r.choice(["-0.5", "0", "0.3", "1"]),
        "input type:pointer scroll_factor %s" % r.choice(["0.5", "1", "1.5", "2", "3"]),
        "input type:pointer natural_scroll " + r.choice(["enabled", "disabled"]),
        "input type:pointer left_handed " + r.choice(["enabled", "disabled"]),
        "input type:pointer middle_emulation enabled",
        "input type:touchpad tap enabled",
        "input type:touchpad natural_scroll enabled",
        "input type:touchpad dwt enabled",
        "input type:touchpad click_method clickfinger",
        "input type:touchpad clickfinger_button_map " + r.choice(["lrm", "lmr"]),
        "input type:touchpad three_finger_drag " + r.choice(["disabled", "three_finger", "four_finger"]),
        "input type:pointer scroll_button_lock " + r.choice(["enabled", "disabled"]),
        "input type:keyboard repeat_delay %d" % r.choice([200, 250, 300, 600]),
        "input type:keyboard repeat_rate %d" % r.choice([25, 40, 50]),
        "input type:keyboard xkb_layout %s" % r.choice(["us", "us,de", "us,ru", "gb"]),
        "input type:keyboard xkb_options %s" % r.choice(
            ["caps:escape", "grp:alt_shift_toggle", "ctrl:nocaps", "compose:ralt"]),
        "input type:keyboard xkb_numlock enabled",
        "input type:keyboard xkb_capslock " + r.choice(["enabled", "disabled"]),
        "input * natural_scroll " + r.choice(["disabled", "enabled"]),
        "input %sptr_1 left_handed enabled" % SYNTH,
        "input %sptr_1 map_to_output %s" % (SYNTH, out),
        "input %stouch_1 map_to_output HEADLESS-2" % SYNTH,
        "input %skbd_1 xkb_layout de" % SYNTH,
    ]
    if os.path.isfile(XKB_FIXTURE):
        lines.append("input %skbd_1 xkb_file %s" % (SYNTH, r.choice([XKB_FIXTURE, XKB_FIXTURE, "-"])))
    return _some(r, lines, 5, 16)


def p_seats(r):
    """Seat config: cursor hiding, fallback, grouping, idle sources, and
    a second seat (seat1) with ptr_1/kbd_1/touch_1 always attached so
    multi-seat concurrency and seat1 ctl commands have two live seats.
    Sometimes seat0 or every seat also gets all devices (`seat seat0 attach *`,
    `seat * attach *`), as multi-seat configs do, so seat1's devices are on
    two seats."""
    extra = _some(r, ["tablet_0", "pad_0"], 0, 2)
    seat1 = ["kbd_1", "ptr_1", "touch_1"] + extra
    lines = ["seat seat0 hide_cursor " + r.choice(["200", "500", "1000", "3000", "when-typing enable"]),
             "seat * fallback true",
             "seat seat0 keyboard_grouping " + r.choice(["none", "smart"]),
             "seat seat0 xcursor_theme default %d" % r.choice([24, 32, 48]),
             "seat seat0 idle_inhibit keyboard pointer",
             "seat * shortcuts_inhibitor " + r.choice(["enable", "disable"]),
             "seat seat0 pointer_constraint " + r.choice(["enable", "disable"])]
    out = _some(r, lines, 2)
    out += ["seat seat1 attach %s%s" % (SYNTH, d) for d in seat1]
    out += _maybe(r, 0.5, "seat seat1 fallback false")
    out += _maybe(r, 0.5, "seat seat1 hide_cursor %d" % r.choice([200, 500, 2000]))
    if r.random() < 0.35:
        out.append(r.choice(["seat seat0 attach *", "seat * attach *"]))
    return out


# real modes (ctl allowlist) up to 2560x1600, each with a rate its panel offers
MODES = ["1280x800@60Hz", "1366x768@60Hz", "1920x1080@60Hz", "1920x1080@144Hz",
         "1920x1200@60Hz", "2560x1440@165Hz", "2560x1600@120Hz", "1280x720@59.940Hz",
         "1024x768@75Hz", "800x1280@60Hz"]


# real VESA DMT / CTA-861 modelines (parsed by output_cmd_modeline)
MODELINES = [
    "83.50 1280 1352 1480 1680 800 803 809 831 -hsync +vsync",
    "148.50 1920 2008 2052 2200 1080 1084 1089 1125 +hsync -vsync",
]


def p_outputs(r):
    """Output modes, scale, transform and position for HEADLESS-1 and for
    outputs made later by create_output, plus output * settings."""
    lines = [
        "output HEADLESS-1 mode " + r.choice(MODES),
        "output HEADLESS-1 scale %s" % r.choice(["1", "1.25", "1.5", "2"]),
        "output HEADLESS-1 transform %s" % r.choice(["normal", "90", "180", "270",
                                                     "flipped-90"]),
        "output HEADLESS-1 position 0 0",
        "output HEADLESS-1 scale_filter " + r.choice(["linear", "nearest", "smart"]),
        "output HEADLESS-1 subpixel " + r.choice(["rgb", "bgr", "none"]),
        "output HEADLESS-2 mode " + r.choice(MODES),
        "output HEADLESS-2 position %s" % r.choice(["1920 0", "-1280 0", "0 1080", "2560 200"]),
        "output HEADLESS-2 scale %s" % r.choice(["1", "1.5", "2"]),
        "output HEADLESS-3 transform 90",
        "output HEADLESS-3 disable",
        "output MODELINE-1 modeline " + r.choice(MODELINES),
        "output * adaptive_sync " + r.choice(["on", "off"]),
        "output * max_render_time %s" % r.choice(["off", "1", "4", "8"]),
        "output * allow_tearing " + r.choice(["yes", "no"]),
        "output * render_bit_depth " + r.choice(["8", "10"]),
    ]
    if os.path.isfile(ICC_FIXTURE):
        cp = r.choice([
            "icc " + ICC_FIXTURE,
            "icc " + ICC_FIXTURE,
            "srgb",
            "--device-primaries srgb",
            "gamma22",
        ])
        lines.append("output HEADLESS-2 color_profile " + cp)
    return _some(r, lines, 4, 12)


def p_bar(r):
    """A bar (one-line `bar ID SUBCOMMAND` form, as sway expands a
    `bar ID { }` block) with the settings real configs have. sway starts
    swaybar_command for it; /bin/true stands in for a bar that exits at
    once, so no bar client runs. Runtime `bar ID mode|hidden_state`
    commands (ctlgen_cov) and IPC GET_BAR_CONFIG then reach its config."""
    bar_id = r.choice(["bar-0", "wlfz-top"])
    b = "bar " + bar_id + " "
    lines = [
        "bar id " + bar_id,
        b + "swaybar_command /bin/true",
        b + "status_command /bin/true",
        b + "position " + r.choice(["top", "bottom"]),
        b + "mode " + r.choice(["dock", "hide", "invisible", "overlay"]),
        b + "hidden_state " + r.choice(["hide", "show"]),
        b + "modifier " + r.choice(["Mod4", "Mod1", "Mod4+Shift", "none"]),
        b + "height %d" % r.choice([0, 20, 24, 30]),
        b + "gaps %s" % r.choice(["4", "4 8", "0 0 4 0"]),
        b + "output " + r.choice(["HEADLESS-1", "*"]),
        b + "output HEADLESS-2",
        b + "tray_output " + r.choice(["HEADLESS-1", "none", "*"]),
        b + "tray_output HEADLESS-2",
        b + "tray_padding %s" % r.choice(["0", "2px", "4 px", "6"]),
        b + "icon_theme " + r.choice(["hicolor", "Adwaita"]),
        b + "font " + r.choice(["pango:monospace 10", "pango:DejaVu Sans Mono 9", "monospace 10"]),
        b + "pango_markup " + r.choice(["enabled", "disabled"]),
        b + "workspace_buttons " + r.choice(["yes", "no"]),
        b + "workspace_min_width %s" % r.choice(["0", "30px", "40 px", "50"]),
        b + "strip_workspace_numbers " + r.choice(["yes", "no"]),
        b + "strip_workspace_name " + r.choice(["yes", "no"]),
        b + "wrap_scroll " + r.choice(["yes", "no"]),
        b + "binding_mode_indicator " + r.choice(["yes", "no"]),
        b + "separator_symbol |",
        b + "status_padding %d" % r.choice([0, 1, 4]),
        b + "status_edge_padding %d" % r.choice([0, 3, 6]),
        b + "bindsym button2 nop wlfz_bar_mid",
        b + "bindsym button3 nop wlfz_bar_rmb",
        b + "bindsym button4 workspace prev_on_output",
        b + "bindsym --release button5 workspace next_on_output",
        b + "bindsym button6 nop wlfz_bar_sleft",
        b + "bindsym button7 nop wlfz_bar_sright",
        b + "bindsym button9 nop wlfz_bar_extra",
        b + "bindsym BTN_TASK nop wlfz_bar_task",
        b + "bindcode 275 nop wlfz_bar_side",
        b + "tray_bindsym button1 Activate",
        b + "tray_bindcode 272 SecondaryActivate",
        b + "tray_bindsym button2 ContextMenu",
        b + "tray_bindsym button3 SecondaryActivate",
        b + "tray_bindsym button4 ScrollUp",
        b + "tray_bindsym button5 ScrollDown",
        b + "tray_bindsym button6 ScrollLeft",
        b + "tray_bindsym button7 ScrollRight",
        b + "tray_bindsym button9 nop",
        b + "tray_bindsym BTN_TASK Activate",
        b + "colors background #222222",
        b + "colors statusline #ffffff",
        b + "colors separator #666666",
        b + "colors focused_background #000000",
        b + "colors focused_statusline #ffffff",
        b + "colors focused_separator #666666",
        b + "colors focused_workspace #4c7899 #285577 #ffffff",
        b + "colors active_workspace #333333 #5f676a #ffffff",
        b + "colors inactive_workspace #333333 #222222 #888888",
        b + "colors urgent_workspace #2f343a #900000 #ffffff",
        b + "colors binding_mode #2f343a #900000 #ffffff",
    ]
    return lines[:2] + _some(r, lines[2:], 6, 22)


def p_modes(r):
    """Binding modes `resize` and `nav` (one-line `mode NAME bindsym ...`
    form, as sway expands a `mode NAME { }` block), each with a way back
    to the default mode; runtime `mode` commands (ctlgen_cov) switch to
    them. Keys are ones the synth keyboard presses."""
    m = "mode " + r.choice(["resize", "--pango_markup resize"]) + " "
    resize = [
        m + "bindsym Left resize shrink width 10 px",
        m + "bindsym Right resize grow width 10 px",
        m + "bindsym Up resize shrink height 10 px",
        m + "bindsym Down resize grow height 10 px",
        m + "bindsym Shift+Left resize shrink width 50 px",
        m + "bindsym a nop wlfz_mode_a",
        m + "bindcode 24 kill",
        m + "bindsym --release q nop wlfz_mode_q",
        m + "bindsym button3 floating toggle",
        m + "bindsym Return mode default",
    ]
    nav = [
        "mode nav bindsym Left focus left",
        "mode nav bindsym Right focus right",
        "mode nav bindsym f fullscreen toggle",
        "mode nav bindsym x move scratchpad",
        "mode nav bindsym Tab focus next",
        "mode nav bindsym 1 workspace number 1",
        "mode nav bindsym Shift+1 move container to workspace number 1",
    ]
    out = [m + "bindsym Escape mode default"] + _some(r, resize, 2, 6)
    if r.random() < 0.7:
        out += ["mode nav bindsym Escape mode default"] + _some(r, nav, 2, 5)
    return out


def p_vars(r):
    """Config variables (`set $var ...`) expanded in bindings, for_window
    rules, and workspace gaps. Keys stay disjoint from all other profiles."""
    ws5 = r.choice(["5", "7"])
    ws6 = r.choice(["6", "8"])
    gap = r.choice([4, 6, 10])
    pad = r.choice([2, 4, 8])
    act = r.choice(["floating toggle", "layout tabbed", "sticky toggle", "nop wlfz_var_act"])
    lines = [
        "set $wlfz_mod Mod4",
        "set $wlfz_ws %s" % ws5,
        "set $wlfz_ws6 %s" % ws6,
        "set $wlfz_mark wlfz_vm1",
        "set $wlfz_gap %d" % gap,
        "set $wlfz_pad %d" % pad,
        "set $wlfz_act %s" % act,
        "set $wlfz_noop /bin/true",
        "bindsym $wlfz_mod+F5 workspace number $wlfz_ws",
        "bindsym $wlfz_mod+Shift+F5 move container to workspace number $wlfz_ws",
        "bindsym $wlfz_mod+F6 $wlfz_act",
        "bindsym $wlfz_mod+F7 mark --add $wlfz_mark",
        'for_window [con_mark="$wlfz_mark"] border pixel 2, opacity 0.9',
        "workspace $wlfz_ws gaps inner $wlfz_gap",
        "workspace $wlfz_ws6 gaps outer $wlfz_pad",
        "exec_always " + r.choice(["$wlfz_noop", "--no-startup-id $wlfz_noop"]),
        "exec " + r.choice(["$wlfz_noop", "--no-startup-id $wlfz_noop"]),
    ]
    return lines[:8] + _some(r, lines[8:], 4, 9)


def p_nogestures(r):
    """No gesture bindings: instance.py skips its default GESTURE_CONFIG
    (`bindgesture swipe:3:*`, pinch and hold), which swallow the matching
    synthetic gestures so that clients never see them. Not drawn by pick();
    the engine adds it (--nogesture-workers). Excludes `gestures`."""
    return ["# no gesture bindings"]


PROFILES = {
    "bindings": p_bindings,
    "gestures": p_gestures,
    "nogestures": p_nogestures,
    "mouse": p_mouse,
    "layout": p_layout,
    "rules": p_rules,
    "input": p_input,
    "seats": p_seats,
    "outputs": p_outputs,
    "bar": p_bar,
    "modes": p_modes,
    "vars": p_vars,
}


def parse(variant):
    """'a:1+b' -> [("a", 1), ("b", 0)] in PROFILES order; ValueError on an
    unknown profile, a bad seed or a repeated profile."""
    out = {}
    for part in (variant or "").split("+"):
        part = part.strip()
        if not part:
            continue
        name, _, seed = part.partition(":")
        if name not in PROFILES:
            raise ValueError("unknown sway config profile %r (have: %s)"
                             % (name, ", ".join(PROFILES)))
        if name in out:
            raise ValueError("profile %r given twice in %r" % (name, variant))
        try:
            out[name] = int(seed) if seed else 0
        except ValueError:
            raise ValueError("bad seed %r for profile %r" % (seed, name))
    if "gestures" in out and "nogestures" in out:
        raise ValueError("profiles 'gestures' and 'nogestures' exclude each other in %r" % (variant,))
    return [(n, out[n]) for n in PROFILES if n in out]


def canonical(variant):
    return "+".join("%s:%d" % ps for ps in parse(variant))


def render(variant, lcms2=True):
    """Config text for a variant ("" for None/empty). When `lcms2` is False,
    ICC `color_profile icc ...` lines are omitted so builds compiled without
    LittleCMS still parse cleanly."""
    parts = parse(variant)
    if not parts:
        return ""
    text = ["# wlfz config variant %s" % canonical(variant)]
    for name, seed in parts:
        r = random.Random("%s:%d" % (name, seed))
        text.append("# profile %s:%d" % (name, seed))
        for ln in PROFILES[name](r):
            if not lcms2 and " color_profile icc " in ln:
                continue
            text.append(ln)
    return "\n".join(text) + "\n"


def without_gestures(variant):
    """`variant` with no gesture bindings at all: its `gestures` profile
    dropped and `nogestures` added (parse() rejects both together)."""
    parts = [(n, sd) for n, sd in parse(variant) if n != "gestures"]
    if not any(n == "nogestures" for n, _ in parts):
        parts.append(("nogestures", 0))
    return "+".join("%s:%d" % (n, sd) for n, sd in sorted(parts, key=lambda x: list(PROFILES).index(x[0])))


def has_nogestures(variant):
    return any(n == "nogestures" for n, _ in parse(variant))


def gestures_allowed(ubsan_halt):
    """The same gate as instance.py's GESTURE_CONFIG: bindgesture makes
    sway run gesture_to_string, a UBSan report on unfixed sway."""
    bg = os.environ.get("WLFZ_SWAY_BINDGESTURE")
    return bg == "1" or (bg != "0" and not ubsan_halt)


def pick(rng, ubsan_halt=True):
    """A random variant: 1-4 distinct profiles, each with a seed."""
    names = [n for n in PROFILES if n != "nogestures"
             and (n != "gestures" or gestures_allowed(ubsan_halt))]
    k = rng.choices([k for k, _ in PICK_WEIGHTS], weights=[w for _, w in PICK_WEIGHTS])[0]
    chosen = set(rng.sample(names, min(k, len(names))))
    return "+".join("%s:%d" % (n, rng.randrange(10000)) for n in PROFILES if n in chosen)

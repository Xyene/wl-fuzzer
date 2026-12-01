"""Random sway commands inside ctl_allowlist.txt, for the mutator."""
import random

MARKS = ["m1", "m2", "m3", "a", "_"]
WS = ["1", "2", "3", "x", "9", "0", "s1"]
OUTS = ["HEADLESS-1", "HEADLESS-2", "HEADLESS-3", "HEADLESS-9"]
DIRS = ["left", "right", "up", "down"]


def _num(r, lo=0, hi=9999, edge=(0, 1, 9999)):
    return str(r.choice(edge)) if r.random() < 0.3 else str(r.randint(lo, hi))


def _crit(r):
    keys = [
        lambda: 'con_mark="%s"' % r.choice(MARKS),
        lambda: 'app_id="%s"' % r.choice(["wlfz", ".*", "^w", "x"]),
        lambda: 'title="%s"' % r.choice([".*", "wlfz.*", "^$", "a"]),
        lambda: 'workspace="%s"' % r.choice(WS + ["__focused__"]),
        lambda: 'con_id=%s' % r.choice(["__focused__", str(r.randint(1, 40))]),
        lambda: r.choice(["floating", "tiling", "urgent=latest", "urgent=oldest"]),
        lambda: 'shell="xdg_shell"',
    ]
    return "[" + " ".join(r.choice(keys)() for _ in range(r.randint(1, 2))) + "] "


def _units(r):
    return r.choice(["", " px", " ppt"])


def gen(r: random.Random) -> str:
    c = _crit(r) if r.random() < 0.35 else ""
    t = r.randrange(40)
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
    o = "output " + r.choice(["*"] + OUTS) + " "
    if t == 27:
        return o + r.choice(["enable", "disable", "toggle", "dpms on", "dpms off", "dpms toggle", "power on", "power off", "power toggle"])
    if t == 28:
        return o + "transform " + r.choice(["normal", "90", "180", "270", "flipped", "flipped-90", "flipped-180", "flipped-270"]) + r.choice(["", "", " clockwise", " anticlockwise"])
    if t == 29:
        return o + "scale " + r.choice(["0", "0.001", "0.5", "1", "1.333", "2", "3.999", "4"])
    if t == 30:
        return o + "position %s%s%s" % (r.choice(["", "-"]) + _num(r, 0, 99999, (0, 99999)), " ", r.choice(["", "-"]) + _num(r, 0, 99999, (0, 99999)))
    if t == 31:
        return o + "mode %s%dx%d" % (r.choice(["", "--custom "]), r.choice([1, 7, 640, 1280, 3840]), r.choice([1, 9, 480, 720, 2160])) + r.choice(["", "@60Hz", "@1Hz", "@999.999Hz"])
    if t == 32:
        return o + r.choice(["scale_filter " + r.choice(["linear", "nearest", "smart"]), "adaptive_sync " + r.choice(["on", "off", "toggle"]),
            "subpixel " + r.choice(["rgb", "bgr", "none"]), "render_bit_depth " + r.choice(["6", "8", "10"]),
            "max_render_time " + r.choice(["off", "0", "5"]), "allow_tearing " + r.choice(["yes", "no"])])
    sp = "seat " + r.choice(["*", "seat0", "-"]) + " "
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

#!/usr/bin/env python3
"""Layout-state x input-sequence sweep for sway (-input builds).

  gen_sweep.py OUTDIR [--random N] [--seed S] [--states a,b] [--seqs x,y] [--x11]

Writes one .wlfz program per (state, sequence) pair to OUTDIR/det/ and,
with --random N, N programs of "a state, then 3 random sequences" to
OUTDIR/rand/. Every program builds its state from real clients (xdg
toplevels with server-side decorations, a layer-shell panel, a session
lock, popups) plus `ctl` layout commands, then drives the input sequence
through `synth` devices: pointer, keyboard, touchscreen, tablet tool,
touchpad gestures and switches. Between steps the clients ack and commit
their configures, so sway's transactions apply as with a live client.

--x11 adds X11 states and sequences (an Xwayland client's windows, see
X_STATES and X_SEQ); without it the output is what it was before they
existed. Run those programs with WLFZ_SWAY_XWAYLAND=1.

Output is deterministic for the same arguments. Every `ctl` line is
checked against the target's ctl policy (`ctl_allowlist.txt` and the hard
denies) before anything is written. Run the programs with run.py, which
adds the key, mouse, switch and gesture bindings these sequences use.
"""
import argparse
import os
import random
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "../../../seeds/gen"))
from lib import P, lock_surface  # noqa: E402

ALLOWLIST = os.path.join(HERE, "..", "ctl_allowlist.txt")
DENY_WORDS = ("exec", "exit", "reload", "bind", "include", "swaybg", "swaynag",
              "for_window", "bar", " bg ", "background", "input ")


def load_policy():
    res = []
    for line in open(ALLOWLIST):
        line = line.rstrip("\n")
        if line and not line.startswith("#"):
            res.append(re.compile("^(" + line + ")$"))
    return res


POLICY = load_policy()


def policy_ok(cmd):
    if any(ch in cmd for ch in ";,") or any(ord(ch) < 32 or ord(ch) > 126 for ch in cmd):
        return False
    if any(w in cmd for w in DENY_WORDS):
        return False
    return any(r.match(cmd) for r in POLICY)


# ---------------------------------------------------------------- targets
# Symbolic positions used by the sequences. States override them, e.g. with
# layout coordinates where no view is visible (empty workspace, no output).
TARGETS = {
    "c0": "@view:0:content", "c1": "@view:1:content", "c2": "@view:2:content",
    "t0": "@view:0:title", "t1": "@view:1:title", "t2": "@view:2:title",
    "bL0": "@view:0:border:left", "bR0": "@view:0:border:right",
    "bT0": "@view:0:border:top", "bB0": "@view:0:border:bottom",
    "bL1": "@view:1:border:left", "bT1": "@view:1:border:top",
    "bB1": "@view:1:border:bottom", "bR1": "@view:1:border:right",
    "k1": "@view:1:corner:br", "k0": "@view:0:corner:tl",
    "tab0": "@tab:0", "tab1": "@tab:1", "tab2": "@tab:2",
    "ft": "@focused:title", "fc": "@focused:content", "fk": "@focused:corner:br",
    "fbR": "@focused:border:right", "ws": "@ws:center", "wsL": "@ws:left",
    "wsR": "@ws:right", "wsT": "@ws:top", "wsB": "@ws:bottom", "wstl": "@ws:tl",
    "out1": "@output:1:center", "out1L": "@output:1:left",
    "pc1": "@con:1:border:bottom", "pt1": "@con:1:title",
}
NOTAB = {"tab0": "@view:0:title", "tab1": "@view:1:title", "tab2": "@view:2:title"}
# fixed layout coordinates on a 1280x800 output with three tiles
COORDS = {
    "c0": "210 420", "c1": "640 420", "c2": "1070 420",
    "t0": "210 10", "t1": "640 10", "t2": "1070 10",
    "bL0": "1 400", "bR0": "425 400", "bT0": "210 1", "bB0": "210 798",
    "bL1": "428 400", "bT1": "640 1", "bB1": "640 798", "bR1": "852 400",
    "k1": "852 798", "k0": "1 1", "tab0": "210 10", "tab1": "640 10", "tab2": "1070 10",
    "ft": "640 10", "fc": "640 420", "fk": "852 798", "fbR": "852 400",
    "pc1": "640 798", "pt1": "640 10",
}

# ---------------------------------------------------------------- states


class S:
    """A program under construction: the lib.P program plus the live windows
    (client, name) that pump() acks and commits."""

    def __init__(self, name, desc):
        self.p = P("valid", name, desc)
        self.wins = []
        self.targets = dict(TARGETS)
        self.c = "c0"

    def ctl(self, cmd):
        if not policy_ok(cmd):
            raise SystemExit("ctl denied by policy: %r" % cmd)
        self.p.ctl(cmd.replace('"', '\\"'))

    def pump(self, rounds=1):
        p = self.p
        for _ in range(rounds):
            for c in sorted({c for c, _ in self.wins}):
                p.rt(c)
            for c, n in self.wins:
                p.r(f"{n}_xs.ack_configure u:$ev!:{n}_xs.configure.0")
                p.r(f"{n}.commit")
            for c in sorted({c for c, _ in self.wins}):
                p.rt(c)

    def win(self, n, c=None):
        c = c or self.c
        self.p.toplevel(c, n, 300, 200, deco=True)
        self.wins.append((c, n))

    def fill(self, names=None):
        # the buffers are sized from the last configure: let the re-tile
        # settle first. sway holds a configure back while an earlier
        # transaction waits (up to its 200 ms timeout), and a toplevel whose
        # size was never set is configured 0x0, an invalid buffer size.
        self.pump()
        for _ in range(3):
            self.p.wait(100)
        self.pump()
        for c, n in self.wins:
            if names is None or n in names:
                self.p.fill_tile(c, n)
        self.pump()

    def destroy(self, n):
        p = self.p
        for c, w in list(self.wins):
            if w == n:
                p.r(f"{n}_deco.destroy")
                p.r(f"{n}_t.destroy")
                p.r(f"{n}_xs.destroy")
                p.r(f"{n}.destroy")
                p.rt(c)
                self.wins.remove((c, w))


def client_setup(s):
    """c0 with the input devices plugged in first, so it sees every seat
    capability, and binds what a toolkit binds: pointer, keyboard, touch,
    gestures, tablet seat."""
    p = s.p
    p.connect("c0")
    for d in ("ptr", "kbd", "touch", "tablet", "pad"):
        s.ctl("synth add " + d)
    p.rt("c0")
    seat = p.g("c0", "seat")
    p.r(f"{seat}.get_pointer new:c0_ptr")
    p.r(f"{seat}.get_keyboard new:c0_kbd")
    p.r(f"{seat}.get_touch new:c0_touch")
    gest = p.g("c0", "gest")
    p.r(f"{gest}.get_swipe_gesture new:c0_gs o:c0_ptr")
    p.r(f"{gest}.get_pinch_gesture new:c0_gp o:c0_ptr")
    p.r(f"{gest}.get_hold_gesture new:c0_gh o:c0_ptr")
    tab = p.g("c0", "tab")
    p.r(f"{tab}.get_tablet_seat new:c0_tseat o:{seat}")
    p.rt("c0")


def tiled(s, names):
    for n in names:
        s.win(n)
    s.pump()
    s.fill()


def st_hsplit(s):
    tiled(s, ["w0", "w1", "w2"])


def st_vsplit(s):
    tiled(s, ["w0", "w1", "w2"])
    s.ctl("layout splitv")
    s.pump()


def st_nested(s):
    # H[w0, V[w1, w2, w3]]
    tiled(s, ["w0", "w1"])
    s.ctl("splitv")
    for n in ("w2", "w3"):
        s.win(n)
    s.pump()
    s.fill(["w2", "w3"])


def st_tabbed(s):
    tiled(s, ["w0", "w1", "w2"])
    s.ctl("layout tabbed")
    s.pump()


def st_stacked(s):
    tiled(s, ["w0", "w1", "w2"])
    s.ctl("layout stacking")
    s.pump()


def st_tab_in_stack(s):
    # stacking[w0, tabbed[w1, w2, w3]]
    tiled(s, ["w0", "w1"])
    s.ctl("layout stacking")
    s.ctl("splith")
    s.ctl("layout tabbed")
    for n in ("w2", "w3"):
        s.win(n)
    s.pump()
    s.fill(["w2", "w3"])


def st_fs_in_tab(s):
    st_tabbed(s)
    s.ctl("fullscreen enable")
    s.pump()


def st_fsg_in_tab(s):
    st_tabbed(s)
    s.ctl("fullscreen enable global")
    s.pump()


def st_fs_ws(s):
    st_hsplit(s)
    s.ctl("[app_id=\"wlfz.w1\"] fullscreen enable")
    s.pump()


def st_float_over(s):
    st_hsplit(s)
    s.ctl("[app_id=\"wlfz.w2\"] floating enable")
    s.ctl("[app_id=\"wlfz.w2\"] focus")
    s.pump()


def st_float_only(s):
    tiled(s, ["w0", "w1", "w2"])
    for n in ("w0", "w1", "w2"):
        s.ctl(f"[app_id=\"wlfz.{n}\"] floating enable")
    s.ctl("[app_id=\"wlfz.w1\"] move position 300 200")
    s.pump()


def st_sticky(s):
    st_float_over(s)
    s.ctl("sticky enable")
    s.ctl("workspace 2")
    s.pump()


def st_float_split(s):
    # a floating split container [w2, w3]
    st_float_over(s)
    s.ctl("splitv")
    s.win("w3")
    s.pump()
    s.fill(["w3"])


def st_scratch_hidden(s):
    st_hsplit(s)
    s.ctl("[app_id=\"wlfz.w2\"] move scratchpad")
    s.pump()


def st_scratch_shown(s):
    st_scratch_hidden(s)
    s.ctl("scratchpad show")
    s.pump()


def st_scratch_split(s):
    # V[w1, w2] moved to the scratchpad as one container, then shown
    st_nested(s)
    s.ctl("[app_id=\"wlfz.w2\"] focus")
    s.ctl("focus parent")
    s.ctl("move scratchpad")
    s.pump()
    s.ctl("scratchpad show")
    s.pump()


def st_scratch_split_hidden(s):
    st_nested(s)
    s.ctl("[app_id=\"wlfz.w2\"] focus")
    s.ctl("focus parent")
    s.ctl("move scratchpad")
    s.pump()


def st_marks(s):
    st_nested(s)
    s.ctl("show_marks yes")
    s.ctl("[app_id=\"wlfz.w0\"] mark a")
    s.ctl("[app_id=\"wlfz.w2\"] mark --add b")
    s.ctl("[app_id=\"wlfz.w3\"] mark --add c")
    s.pump()


def st_empty_ws(s):
    st_hsplit(s)
    s.ctl("workspace 3")
    s.pump()


def st_two_outputs(s):
    s.ctl("create_output")
    s.p.rt("c0")
    tiled(s, ["w0", "w1", "w2", "w3"])
    s.ctl("[app_id=\"wlfz.w2\"] move container to output HEADLESS-2")
    s.ctl("[app_id=\"wlfz.w3\"] move container to output HEADLESS-2")
    s.ctl("focus output HEADLESS-1")
    s.pump()


def st_two_outputs_tabbed(s):
    st_two_outputs(s)
    s.ctl("focus output HEADLESS-2")
    s.ctl("layout tabbed")
    s.pump()


def st_output_disabled(s):
    st_two_outputs(s)
    s.ctl("output HEADLESS-2 disable")
    s.pump()


def st_no_outputs(s):
    st_hsplit(s)
    s.ctl("output HEADLESS-1 disable")
    s.pump()
    s.targets.update(COORDS)


def st_locked(s):
    st_hsplit(s)
    p = s.p
    p.connect("c1")
    slm = p.g("c1", "slm")
    out = p.g("c1", "out")
    p.r(f"{slm}.lock new:lk")
    p.rt("c1")
    lock_surface(p, "c1", "lks", "lk", out)
    s.pump()


def st_locked_nosurface(s):
    st_hsplit(s)
    p = s.p
    p.connect("c1")
    slm = p.g("c1", "slm")
    p.r(f"{slm}.lock new:lk")
    p.rt("c1")
    s.pump()


def st_layer_panel(s):
    p = s.p
    p.connect("c2")
    out = p.g("c2", "out")
    layer = p.g("c2", "layer")
    p.r(f"{p.g('c2', 'comp')}.create_surface new:ly")
    p.r(f'{layer}.get_layer_surface new:lyf o:ly o:{out} u:2 s:"panel"')
    p.r("lyf.set_size u:0 u:30")
    p.r("lyf.set_anchor u:13")
    p.r("lyf.set_exclusive_zone i:30")
    p.r("ly.commit")
    p.rt("c2")
    p.r("lyf.ack_configure u:$ev:lyf.configure.0")
    p.shm_buffer("c2", "lyb", 1280, 30, "30")
    p.attach("ly", "lyb", 1280, 30)
    p.rt("c2")
    tiled(s, ["w0", "w1", "w2"])


def st_layer_tabbed(s):
    st_layer_panel(s)
    s.ctl("layout tabbed")
    s.pump()


def st_popup_grab(s):
    st_hsplit(s)
    p = s.p
    s.ctl("synth ptr click BTN_LEFT @view:0:content")
    p.rt("c0")
    p.positioner("c0", "pos0", 160, 120, ax=20, ay=20)
    p.popup("c0", "pu0", "w0_xs", "pos0", grab_serial="$serial")
    p.popup_map("c0", "pu0", 160, 120)
    s.pump()


def st_popup_nograb(s):
    st_hsplit(s)
    p = s.p
    p.positioner("c0", "pos0", 160, 120, ax=20, ay=20)
    p.popup("c0", "pu0", "w1_xs", "pos0")
    p.popup_map("c0", "pu0", 160, 120)
    s.pump()


def st_urgent(s):
    st_hsplit(s)
    s.ctl("[app_id=\"wlfz.w2\"] move container to workspace 2")
    s.ctl("[app_id=\"wlfz.w2\"] urgent enable")
    s.pump()


def st_focus_parent(s):
    st_nested(s)
    s.ctl("[app_id=\"wlfz.w2\"] focus")
    s.ctl("focus parent")
    s.pump()


def st_focus_parent_ws(s):
    st_nested(s)
    s.ctl("focus parent")
    s.ctl("focus parent")
    s.ctl("focus parent")
    s.pump()


def st_gaps(s):
    s.ctl("gaps inner all set 20")
    s.ctl("gaps outer all set 10")
    st_nested(s)


def st_border_pixel(s):
    s.ctl("default_border pixel 3")
    st_nested(s)


def st_single(s):
    tiled(s, ["w0"])


STATES = {
    "hsplit": (st_hsplit, False), "vsplit": (st_vsplit, False),
    "nested": (st_nested, False), "tabbed": (st_tabbed, True),
    "stacked": (st_stacked, True), "tab_in_stack": (st_tab_in_stack, True),
    "fs_in_tab": (st_fs_in_tab, True), "fsg_in_tab": (st_fsg_in_tab, True),
    "fs_ws": (st_fs_ws, False), "float_over": (st_float_over, False),
    "float_only": (st_float_only, False), "sticky": (st_sticky, False),
    "float_split": (st_float_split, False), "scratch_hidden": (st_scratch_hidden, False),
    "scratch_shown": (st_scratch_shown, False), "scratch_split": (st_scratch_split, False),
    "scratch_split_hidden": (st_scratch_split_hidden, False),
    "marks": (st_marks, False), "empty_ws": (st_empty_ws, False),
    "two_outputs": (st_two_outputs, False), "two_outputs_tabbed": (st_two_outputs_tabbed, True),
    "output_disabled": (st_output_disabled, False), "no_outputs": (st_no_outputs, False),
    "locked": (st_locked, False), "locked_nosurface": (st_locked_nosurface, False),
    "layer_panel": (st_layer_panel, False), "layer_tabbed": (st_layer_tabbed, True),
    "popup_grab": (st_popup_grab, False), "popup_nograb": (st_popup_nograb, False),
    "urgent": (st_urgent, False), "focus_parent": (st_focus_parent, False),
    "focus_parent_ws": (st_focus_parent_ws, False), "gaps": (st_gaps, False),
    "border_pixel": (st_border_pixel, False), "single": (st_single, False),
}

# -- X11 states (--x11): an X client x0 over the hsplit layout or on an
# empty workspace. p0 is its window: managed in xw_managed, else
# override-redirect at 100,100 200x150;
# a "grab" one has no window type, so sway focuses it on map, and it takes
# the X input focus and grabs the keyboard like dmenu. x0 logs its events
# (`x11 log`), so results show where keys went.


def x_or(s, typ=None, grab=False, ev="key,button,focus,structure"):
    p = s.p
    p.o("x11 connect x0", "x11 log x0",
        f"x11 create x0 p0 root 100 100 200 150 or ev={ev}")
    if typ:
        p.o(f"x11 prop p0 _NET_WM_WINDOW_TYPE ATOM 32 a:_NET_WM_WINDOW_TYPE_{typ}")
    p.o("x11 map p0", "x11 sync x0")
    if grab:
        p.o("x11 focus p0 revert=parent", "x11 grab x0 p0 kbd", "x11 sync x0")
    s.pump()


def st_xw_or_grab(s):
    st_hsplit(s)
    x_or(s, grab=True)


def st_xw_or_grab_empty(s):
    st_empty_ws(s)
    x_or(s, grab=True)


def st_xw_or_menu(s):
    st_hsplit(s)
    x_or(s, typ="POPUP_MENU")


def st_xw_managed(s):
    st_hsplit(s)
    p = s.p
    p.o("x11 connect x0", "x11 log x0",
        "x11 create x0 p0 root 0 0 300 200 ev=key,button,focus,structure,property",
        "x11 prop p0 WM_NAME STRING 8 s:\"wlfz-x1\"",
        "x11 prop p0 WM_PROTOCOLS ATOM 32 a:WM_DELETE_WINDOW a:WM_TAKE_FOCUS",
        "x11 prop p0 WM_HINTS WM_HINTS 32 1 1 0 0 0 0 0 0 0",
        "x11 map p0", "x11 sync x0", "wait 50", "x11 sync x0")
    s.pump()


def st_xw_locked_or(s):
    st_xw_or_grab(s)
    st_lock_on_top(s)


def st_lock_on_top(s):
    p = s.p
    p.connect("c1")
    slm = p.g("c1", "slm")
    out = p.g("c1", "out")
    p.r(f"{slm}.lock new:lk")
    p.rt("c1")
    lock_surface(p, "c1", "lks", "lk", out)
    s.pump()


X_STATES = {
    "xw_or_grab": (st_xw_or_grab, False), "xw_or_grab_empty": (st_xw_or_grab_empty, False),
    "xw_or_menu": (st_xw_or_menu, False), "xw_managed": (st_xw_managed, False),
    "xw_locked_or": (st_xw_locked_or, False),
}

# ---------------------------------------------------------------- sequences
# A sequence is a list of steps. A step is a ctl command (with {target}
# placeholders), "~" (the clients ack and commit), "!destroy wN" (the client
# destroys a window) or "!disconnect" (the client c0 goes away).
SEQ = {}


def seq(name, *steps):
    assert name not in SEQ, name
    SEQ[name] = list(steps)


# -- pointer clicks and scrolls
seq("click_title", "synth ptr click BTN_LEFT {t1}", "~")
seq("dblclick_title", "synth ptr click BTN_LEFT {t1}", "synth ptr click BTN_LEFT {t1}", "~")
seq("click_border", "synth ptr click BTN_LEFT {bR0}", "~")
seq("click_gap", "synth ptr move {bR0}", "synth ptr rel 8 0", "synth ptr click BTN_LEFT", "~")
seq("click_empty", "synth ptr click BTN_LEFT {wstl}", "~")
seq("click_content", "synth ptr click BTN_LEFT {c2}", "~")
seq("middle_title", "synth ptr click BTN_MIDDLE {t1}", "~")
seq("right_title", "synth ptr click BTN_RIGHT {t1}", "~")
seq("right_border", "synth ptr click BTN_RIGHT {bB1}", "~")
seq("side_buttons", "synth ptr click BTN_SIDE {c1}", "synth ptr click BTN_EXTRA {t0}", "~")
seq("mod_middle", "synth kbd press KEY_LEFTMETA", "synth ptr click BTN_MIDDLE {c1}",
    "synth kbd release KEY_LEFTMETA", "~")
seq("scroll_title", "synth ptr move {t1}", "synth ptr scroll v 3", "synth ptr scroll v -5",
    "synth ptr scroll h 2 finger", "~")
seq("scroll_tab", "synth ptr move {tab1}", "synth ptr scroll v 1", "synth ptr scroll v 1",
    "synth ptr scroll v -1 continuous", "~")
seq("scroll_mod_ws", "synth kbd press KEY_LEFTMETA", "synth ptr move {c0}", "synth ptr scroll v 2",
    "synth ptr scroll v -1", "synth kbd release KEY_LEFTMETA", "~")
seq("hover_sweep", "synth ptr move {c0}", "synth ptr move {t1}", "synth ptr move {bR1}",
    "synth ptr move {out1}", "synth ptr move {c2}", "~")

# -- pointer title drags to every drop zone (move_tiling)
DROPS = {
    "left": ["synth ptr move {bL0}", "synth ptr rel 12 0"],
    "right": ["synth ptr move {bR0}", "synth ptr rel -12 0"],
    "top": ["synth ptr move {bT0}", "synth ptr rel 0 12"],
    "bottom": ["synth ptr move {bB0}", "synth ptr rel 0 -12"],
    "center": ["synth ptr move {c0}"],
    "title": ["synth ptr move {t0}"],
    "tab": ["synth ptr move {tab0}"],
    "self": ["synth ptr move {c1}"],
    "ws_left": ["synth ptr move {wsL}"],
    "ws_right": ["synth ptr move {wsR}"],
    "ws_top": ["synth ptr move {wsT}"],
    "ws_bottom": ["synth ptr move {wsB}"],
    "parent_title": ["synth ptr move {pt1}"],
    "other_output": ["synth ptr move {out1}"],
    "other_output_edge": ["synth ptr move {out1L}", "synth ptr rel 12 0"],
}
for z, mv in DROPS.items():
    seq("drag_title_" + z, "synth ptr move {t1}", "synth ptr press BTN_LEFT",
        "synth ptr rel 0 25", *mv, "synth ptr rel 1 1", "synth ptr release BTN_LEFT", "~")
seq("drag_title_cancel_small", "synth ptr move {t1}", "synth ptr press BTN_LEFT",
    "synth ptr rel 3 2", "synth ptr release BTN_LEFT", "~")
seq("drag_mod_tiling", "synth kbd press KEY_LEFTMETA", "synth ptr move {c1}",
    "synth ptr press BTN_LEFT", "synth ptr rel 0 30", "synth ptr move {bL0}", "synth ptr rel 12 0",
    "synth ptr release BTN_LEFT", "synth kbd release KEY_LEFTMETA", "~")
seq("drag_parent_title", "synth ptr move {pt1}", "synth ptr press BTN_LEFT", "synth ptr rel 0 25",
    "synth ptr move {c0}", "synth ptr release BTN_LEFT", "~")

# -- floating move / resize
seq("drag_float_title", "synth ptr drag BTN_LEFT {ft} by 140 90", "~")
seq("drag_float_far", "synth ptr drag BTN_LEFT {ft} by -1500 -900", "~")
seq("drag_float_to_output", "synth ptr move {ft}", "synth ptr press BTN_LEFT",
    "synth ptr move {out1}", "synth ptr release BTN_LEFT", "~")
seq("mod_drag_move", "synth kbd press KEY_LEFTMETA", "synth ptr drag BTN_LEFT {c1} by 120 80",
    "synth kbd release KEY_LEFTMETA", "~")
seq("mod_drag_resize", "synth kbd press KEY_LEFTMETA", "synth ptr drag BTN_RIGHT {fc} by -90 70",
    "synth kbd release KEY_LEFTMETA", "~")
seq("mod_drag_resize_tiled", "synth kbd press KEY_LEFTMETA", "synth ptr drag BTN_RIGHT {c1} by 150 -60",
    "synth kbd release KEY_LEFTMETA", "~")
seq("mod_release_mid", "synth kbd press KEY_LEFTMETA", "synth ptr move {fc}", "synth ptr press BTN_LEFT",
    "synth ptr rel 40 40", "synth kbd release KEY_LEFTMETA", "synth ptr rel 40 40",
    "synth ptr release BTN_LEFT", "~")

# -- border / corner resize, tiling resize across splits
seq("resize_border_r", "synth ptr drag BTN_LEFT {bR0} by 200 0", "~")
seq("resize_border_l", "synth ptr drag BTN_LEFT {bL1} by -260 0", "~")
seq("resize_border_b", "synth ptr drag BTN_LEFT {bB1} by 0 -300", "~")
seq("resize_border_t", "synth ptr drag BTN_LEFT {bT1} by 0 250", "~")
seq("resize_corner", "synth ptr drag BTN_LEFT {k1} by -150 -120", "~")
seq("resize_corner_tl", "synth ptr drag BTN_LEFT {k0} by 60 60", "~")
seq("resize_far", "synth ptr drag BTN_LEFT {bR0} by 3000 0", "~")
seq("resize_collapse", "synth ptr drag BTN_LEFT {bR0} by -1200 0", "~")
seq("resize_parent", "synth ptr drag BTN_LEFT {pc1} by 0 -200", "~")
seq("resize_float_corner", "synth ptr drag BTN_LEFT {fk} by 90 70", "~")
seq("resize_float_border", "synth ptr drag BTN_LEFT {fbR} by -400 0", "~")

# -- touch
seq("touch_tap_title", "synth touch tap {t1}", "~")
seq("touch_tap_content", "synth touch tap {c2}", "~")
seq("touch_tap_tab", "synth touch tap {tab2}", "~")
seq("touch_tap_border", "synth touch tap {bR0}", "~")
seq("touch_drag_title", "synth touch drag {t1} {c0}", "~")
seq("touch_drag_title_edge", "synth touch down 0 {t1}", "synth touch motion 0 {bL0}", "synth touch motion 0 {bL0}",
    "synth touch up 0", "~")
seq("touch_drag_output", "synth touch drag {t1} {out1}", "~")
seq("touch_drag_float", "synth touch drag {ft} by 100 100", "~")
seq("touch_drag_content", "synth touch drag {c0} {c1}", "~")
seq("touch_drag_border", "synth touch drag {bR0} by 150 0", "~")
seq("touch_longpress_title", "synth touch hold {t1}", "synth touch motion 0 {t1}", "synth touch up 0", "~")
seq("touch_longpress_content", "synth touch hold {c1}", "synth touch motion 0 {c2}", "synth touch up 0", "~")
seq("touch_two_fingers", "synth touch down 0 {c0}", "synth touch down 1 {t1}", "synth touch motion 1 {c2}",
    "synth touch motion 0 {t2}", "synth touch up 0", "synth touch up 1", "~")
seq("touch_cancel_drag", "synth touch down 0 {t1}", "synth touch motion 0 {c0}", "synth touch cancel 0", "~")

# -- tablet
seq("tablet_tap_title", "synth tablet pen tap {t1}", "~")
seq("tablet_tap_content", "synth tablet pen tap {c1}", "synth tablet pen out", "~")
seq("tablet_drag_title", "synth tablet pen drag {t1} {c0}", "synth tablet pen out", "~")
seq("tablet_drag_title_output", "synth tablet pen drag {t1} {out1}", "synth tablet pen out", "~")
seq("tablet_drag_border", "synth tablet pen drag {bR0} by 150 0", "synth tablet pen out", "~")
seq("tablet_drag_float", "synth tablet pen drag {ft} by 120 -60", "synth tablet pen out", "~")
seq("tablet_prox_out_mid_drag", "synth tablet pen in {t1}", "synth tablet pen down", "synth tablet pen move {c0}",
    "synth tablet pen out", "~", "synth tablet pen in {c2}", "synth tablet pen move {c1}",
    "synth tablet pen out", "~")
seq("tablet_prox_out_mid_resize", "synth tablet pen in {bR0}", "synth tablet pen down",
    "synth tablet pen move {c1}", "synth tablet pen out", "~", "synth tablet pen in {c0}", "synth tablet pen out", "~")
seq("tablet_eraser_switch", "synth tablet pen in {t1}", "synth tablet pen down", "synth tablet pen move {c0}",
    "synth tablet pen up", "synth tablet pen out", "synth tablet eraser in {t1}", "synth tablet eraser down",
    "synth tablet eraser move {c2}", "synth tablet eraser up", "synth tablet eraser out", "~")
seq("tablet_mod_drag", "synth kbd press KEY_LEFTMETA", "synth tablet pen drag {c1} by 100 50",
    "synth kbd release KEY_LEFTMETA", "synth tablet pen out", "~")
seq("tablet_button_title", "synth tablet pen in {t1}", "synth tablet pen button BTN_STYLUS press",
    "synth tablet pen move {c0}", "synth tablet pen button BTN_STYLUS release", "synth tablet pen out", "~")
seq("tablet_mouse_tool", "synth tablet mouse in {c0}", "synth tablet mouse move {t1}", "synth tablet mouse down",
    "synth tablet mouse move {c2}", "synth tablet mouse up", "synth tablet mouse out", "~")
seq("pad_buttons", "synth tablet pen in {c1}", "synth tablet pen out", "synth pad button 0 press",
    "synth pad ring 0 90", "synth pad strip 0 0.5", "synth pad button 0 release", "synth pad mode 1", "~")

# -- gestures (bound: swipe 3 left/right workspace, swipe 4 up nop, swipe 4
#    down move scratchpad, swipe 4 left move to prev workspace, pinch 2 in
#    floating toggle, pinch 4 in kill, hold 3 nop)
seq("swipe3_right", "synth ptr move {c1}", "synth ptr swipe 3 300 0", "~")
seq("swipe3_left", "synth ptr move {c1}", "synth ptr swipe 3 -300 0", "~")
seq("swipe4_up", "synth ptr move {c1}", "synth ptr swipe 4 0 -250", "~")
seq("swipe4_down", "synth ptr move {c1}", "synth ptr swipe 4 0 250", "~")
seq("swipe4_left", "synth ptr move {c1}", "synth ptr swipe 4 -250 0", "~")
seq("swipe5_unbound", "synth ptr move {c1}", "synth ptr swipe 5 100 100", "~")
seq("pinch2_in", "synth ptr move {c1}", "synth ptr pinch 2 0.5 0", "~")
seq("pinch2_in_twice", "synth ptr move {c1}", "synth ptr pinch 2 0.5 0", "~", "synth ptr pinch 2 0.5 0", "~")
seq("pinch3_out_cw", "synth ptr move {c1}", "synth ptr pinch 3 1.6 40", "~")
seq("pinch4_in", "synth ptr move {c1}", "synth ptr pinch 4 0.4 0", "~")
seq("hold3", "synth ptr move {c1}", "synth ptr hold 3", "~")
seq("swipe_cancel", "synth ptr move {c1}", "synth ptr swipe begin 3", "synth ptr swipe update 120 0",
    "synth ptr swipe end cancel", "~")
seq("swipe_mid_kill", "synth ptr move {c1}", "synth ptr swipe begin 4", "synth ptr swipe update 0 120",
    "synth kbd tap KEY_LEFTMETA KEY_LEFTSHIFT KEY_Q", "~", "synth ptr swipe update 0 120", "synth ptr swipe end", "~")
seq("pinch_mid_ws", "synth ptr move {c1}", "synth ptr pinch begin 2", "synth ptr pinch update 0 0 0.7 0",
    "synth kbd tap KEY_LEFTMETA KEY_2", "~", "synth ptr pinch update 0 0 0.5 0", "synth ptr pinch end", "~")
seq("swipe_during_drag", "synth ptr move {t1}", "synth ptr press BTN_LEFT", "synth ptr rel 0 30",
    "synth ptr swipe 3 300 0", "~", "synth ptr move {c0}", "synth ptr release BTN_LEFT", "~")
seq("pinch_during_float_drag", "synth ptr move {ft}", "synth ptr press BTN_LEFT", "synth ptr rel 20 20",
    "synth ptr pinch 2 0.5 0", "~", "synth ptr rel 20 20", "synth ptr release BTN_LEFT", "~")

# -- switches (lid on: output HEADLESS-1 disable, lid off: enable)
seq("lid_close_open", "synth lid on", "~", "synth lid off", "~")
seq("lid_close", "synth lid on", "~")
seq("lid_close_mid_drag", "synth ptr move {t1}", "synth ptr press BTN_LEFT", "synth ptr rel 0 30",
    "synth ptr move {c0}", "synth lid on", "~", "synth ptr rel 10 10", "synth ptr release BTN_LEFT",
    "synth lid off", "~")
seq("lid_close_mid_touch", "synth touch down 0 {t1}", "synth touch motion 0 {c0}", "synth lid on", "~",
    "synth touch motion 0 {c1}", "synth touch up 0", "synth lid off", "~")
seq("tabletmode_toggle", "synth tabletmode on", "~", "synth tabletmode off", "~")

# -- keyboard bindings and commands in the middle of a drag. A drag is
#    started (D), an action runs, the drag continues and ends.
DRAGS = {
    "ptitle": (["synth ptr move {t1}", "synth ptr press BTN_LEFT", "synth ptr rel 0 25", "synth ptr move {c0}"],
               ["synth ptr move {bL0}", "synth ptr rel 12 0", "synth ptr release BTN_LEFT"]),
    "pborder": (["synth ptr move {bR0}", "synth ptr press BTN_LEFT", "synth ptr rel 60 0"],
                ["synth ptr rel 60 0", "synth ptr release BTN_LEFT"]),
    "pfloat": (["synth ptr move {ft}", "synth ptr press BTN_LEFT", "synth ptr rel 40 30"],
               ["synth ptr rel 60 40", "synth ptr release BTN_LEFT"]),
    "pmodresize": (["synth kbd press KEY_LEFTMETA", "synth ptr move {fc}", "synth ptr press BTN_RIGHT",
                    "synth ptr rel -30 20", "synth kbd release KEY_LEFTMETA"],
                   ["synth ptr rel -40 30", "synth ptr release BTN_RIGHT"]),
    "touch": (["synth touch down 0 {t1}", "synth touch motion 0 {c0}"],
              ["synth touch motion 0 {bL0}", "synth touch up 0"]),
    "tablet": (["synth tablet pen in {t1}", "synth tablet pen down", "synth tablet pen move {c0}"],
               ["synth tablet pen move {bL0}", "synth tablet pen up", "synth tablet pen out"]),
}
MID = {
    "key_move": ["synth kbd tap KEY_LEFTMETA KEY_LEFTSHIFT KEY_RIGHT"],
    "key_kill": ["synth kbd tap KEY_LEFTMETA KEY_LEFTSHIFT KEY_Q"],
    "key_fullscreen": ["synth kbd tap KEY_LEFTMETA KEY_F"],
    "key_fullscreen_global": ["synth kbd tap KEY_LEFTMETA KEY_LEFTSHIFT KEY_F"],
    "key_tabbed": ["synth kbd tap KEY_LEFTMETA KEY_W"],
    "key_stacking": ["synth kbd tap KEY_LEFTMETA KEY_S"],
    "key_toggle_split": ["synth kbd tap KEY_LEFTMETA KEY_E"],
    "key_floating": ["synth kbd tap KEY_LEFTMETA KEY_LEFTSHIFT KEY_SPACE"],
    "key_scratchpad": ["synth kbd tap KEY_LEFTMETA KEY_LEFTSHIFT KEY_MINUS"],
    "key_scratch_show": ["synth kbd tap KEY_LEFTMETA KEY_MINUS"],
    "key_ws2": ["synth kbd tap KEY_LEFTMETA KEY_2"],
    "key_move_ws2": ["synth kbd tap KEY_LEFTMETA KEY_LEFTSHIFT KEY_2"],
    "key_move_output": ["synth kbd tap KEY_LEFTMETA KEY_LEFTSHIFT KEY_O"],
    "key_focus_parent": ["synth kbd tap KEY_LEFTMETA KEY_A"],
    "key_sticky": ["synth kbd tap KEY_LEFTMETA KEY_LEFTSHIFT KEY_S"],
    "ipc_kill_other": ["[app_id=\"wlfz.w0\"] kill"],
    "client_destroy_dragged": ["!destroy w1"],
    "client_destroy_target": ["!destroy w0"],
    "client_disconnect": ["!disconnect"],
    "output_removed": ["output HEADLESS-1 disable"],
    "output2_removed": ["output HEADLESS-2 disable"],
    "seat_move_device": ["seat seat1 attach 0:0:wlfz_synth_ptr_0", "seat seat1 attach 0:0:wlfz_synth_touch_0",
                         "seat seat1 attach 0:0:wlfz_synth_tablet_0"],
    "device_unplug": ["synth unplug ptr", "synth unplug touch", "synth unplug tablet"],
    "lock": ["!lock"],
}
for dn, (pre, post) in DRAGS.items():
    for mn, mid in MID.items():
        seq(f"mid_{dn}_{mn}", *pre, "~", *mid, "~", *post, "~")

# X11 sequences (--x11): "!x ..." steps are x11 ops of x0 (followed by a
# sync), on the windows the X states create, "!xsync" reads x0's events
# (into its log); plain steps are ctl commands.
X_SEQ = {
    "x_activate_key": ["!x msg x0 p0 _NET_ACTIVE_WINDOW 1 0 0 0 0", "synth kbd tap KEY_A", "!xsync"],
    "x_lock_key": ["!lock", "synth kbd tap KEY_A", "!xsync", "~", "synth kbd tap KEY_B", "!xsync"],
    "x_map_locked_key": ["!lock", "!x create x0 p1 root 300 300 200 150 or ev=key,focus",
                         "!x map p1", "!x grab x0 p1 kbd", "synth kbd tap KEY_A", "!xsync"],
    "x_unmap_key": ["!x unmap p0", "synth kbd tap KEY_A", "!xsync", "!x map p0",
                    "synth kbd tap KEY_B", "!xsync"],
    "x_ungrab_key": ["!x ungrab x0 kbd", "synth kbd tap KEY_A", "!xsync"],
    "x_grab_ptr_click": ["!x grab x0 p0 ptr ev=button,motion", "synth ptr move {c1}",
                         "synth ptr press BTN_LEFT", "synth ptr release BTN_LEFT", "!xsync",
                         "!x ungrab x0 ptr"],
    "x_click_or": ["synth ptr move 200 175", "synth ptr press BTN_LEFT",
                   "synth ptr release BTN_LEFT", "synth kbd tap KEY_A", "!xsync"],
    "x_warp": ["!x warp x0 p0 10 10", "synth ptr rel 5 5", "synth kbd tap KEY_A", "!xsync"],
    "x_destroy_grabbed": ["!x destroy p0", "synth kbd tap KEY_A", "!xsync"],
}


def add_x11():
    """--x11: the X states and sequences join the sweep."""
    STATES.update(X_STATES)
    for name, steps in X_SEQ.items():
        seq(name, *steps)
    CATS["x11"] = list(X_SEQ)


CATS = {
    "click": [k for k in SEQ if k.startswith(("click", "dblclick", "middle", "right", "side", "mod_middle",
                                              "scroll", "hover"))],
    "drag": [k for k in SEQ if k.startswith(("drag", "mod_drag", "mod_release", "resize"))],
    "touch": [k for k in SEQ if k.startswith("touch")],
    "tablet": [k for k in SEQ if k.startswith(("tablet", "pad"))],
    "gesture": [k for k in SEQ if k.startswith(("swipe", "pinch", "hold"))],
    "switch": [k for k in SEQ if k.startswith(("lid", "tabletmode"))],
    "mid": [k for k in SEQ if k.startswith("mid_")],
}


def emit_seq(s, name):
    p = s.p
    p.c(f"seq {name}")
    for step in SEQ[name]:
        if step == "~":
            s.pump()
        elif step.startswith("!destroy "):
            s.destroy(step.split()[1])
        elif step == "!disconnect":
            p.disconnect("c0")
            s.wins = [w for w in s.wins if w[0] != "c0"]
        elif step == "!lock":
            if "c3" in p.connected:     # two sequences that lock
                continue
            p.connect("c3")
            slm = p.g("c3", "slm")
            p.r(f"{slm}.lock new:lk3")
            p.rt("c3")
        elif step == "!xsync":
            p.o("x11 sync x0")
        elif step.startswith("!x "):
            p.o("x11 " + step[3:], "x11 sync x0")
        else:
            cmd = step.format(**s.targets)
            if "c0" not in p.connected and not cmd.startswith(("synth", "seat", "output")):
                continue
            s.ctl(cmd)
            if "c0" in p.connected:
                p.rt("c0")


def build(name, state, seqs, desc, keep_devices=False):
    s = S(name, desc)
    fn, tabbed = STATES[state]
    if not tabbed:
        s.targets.update(NOTAB)
    client_setup(s)
    fn(s)
    s.p.c(f"state {state} ready")
    for q in seqs:
        emit_seq(s, q)
    if not keep_devices:
        s.ctl("synth reset")
    for c in sorted(s.p.connected):
        s.p.rt(c)
    # every configure is acked at most once: lib.P acks with $ev, the pumps
    # with $ev!, and acking a serial twice is a protocol error
    return s.p.text().replace("ack_configure u:$ev:", "ack_configure u:$ev!:")


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("out")
    ap.add_argument("--random", type=int, default=0)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--states")
    ap.add_argument("--seqs")
    ap.add_argument("--no-det", action="store_true")
    ap.add_argument("--x11", action="store_true",
                    help="add the X11 states and sequences (run with WLFZ_SWAY_XWAYLAND=1)")
    ap.add_argument("--keep-devices", action="store_true",
                    help="no `synth reset` at the end: the devices stay until the "
                         "checkpoint (run.py --kbd reads the keyboard focus there)")
    a = ap.parse_args()
    if a.x11:
        add_x11()
    states = a.states.split(",") if a.states else list(STATES)
    seqs = a.seqs.split(",") if a.seqs else list(SEQ)
    for x in states:
        assert x in STATES, x
    for x in seqs:
        assert x in SEQ, x
    n = 0
    if not a.no_det:
        d = os.path.join(a.out, "det")
        os.makedirs(d, exist_ok=True)
        for st in states:
            for q in seqs:
                # X sequences act on the X states' windows only
                if q in X_SEQ and st not in X_STATES and not a.seqs:
                    continue
                nm = f"{st}__{q}"
                with open(os.path.join(d, nm + ".wlfz"), "w") as f:
                    f.write(build(nm, st, [q], f"state {st}, sequence {q}", a.keep_devices))
                n += 1
    if a.random:
        d = os.path.join(a.out, "rand")
        os.makedirs(d, exist_ok=True)
        rng = random.Random(a.seed)
        cats = list(CATS)
        for i in range(a.random):
            st = rng.choice(states)
            cs = cats if st in X_STATES else [c for c in cats if c != "x11"]
            picks = [rng.choice(CATS[c]) for c in rng.sample(cs, 3)]
            picks = [q for q in picks if q in seqs] or [rng.choice(seqs)]
            nm = "r%05d__%s" % (i, st)
            with open(os.path.join(d, nm + ".wlfz"), "w") as f:
                f.write(build(nm, st, picks, f"state {st}, sequences {' '.join(picks)}",
                              a.keep_devices))
            n += 1
    print(f"{n} programs, {len(states)} states, {len(seqs)} sequences")


if __name__ == "__main__":
    main()

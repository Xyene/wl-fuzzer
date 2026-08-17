#!/usr/bin/env python3
"""Generate the labwc seeds in valid/ (python3 gen_labwc.py [OUTDIR]).

They drive labwc's own window management the way a user does, through a
virtual keyboard and pointer (client c3): the keybinds and menus of
targets/labwc/config/, labwc's server-side decorations, outputs and
workspaces. Configures are acked with $ev! after every step, so an ack
with no new configure is a skip:stale, not a protocol error."""
import os
import sys

OUT = sys.argv[1] if len(sys.argv) > 1 else \
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "valid")
KEY = dict(ALT=56, META=125, SHIFT=42, TAB=15, A=30, F=33, LEFT=105, RIGHT=106, UP=103,
           DOWN=108, U=22, Y=21, I=23, S=31, B=48, T=20, O=24, K1=2, K2=3, K3=4, R=19,
           M=50, E=18, Z=44, EQUAL=13, MINUS=12, D=32, F4=62, SPACE=57, V=47, N=49,
           J=36, Q=16, W=17, L=38, ESC=1, ENTER=28)
MOD = dict(SHIFT=1, ALT=8, META=64)

class P:
    def __init__(s, name, desc, expect):
        s.name = name
        s.l = ["# wlfz v1", "# valid/%s: %s" % (name, desc), "# expect: " + " ".join(expect), ""]
        s.t = 10
    def a(s, *ls): s.l.extend(ls)
    def ts(s):
        s.t += 1
        return s.t
    def vk(s, c="c3"):
        s.a("connect %s" % c, "bind %s %s_seat wl_seat 9" % (c, c),
            "bind %s %s_vkm zwp_virtual_keyboard_manager_v1 1" % (c, c),
            "req %s_vkm.create_virtual_keyboard o:%s_seat new:vk" % (c, c),
            "req vk.keymap u:1 h:keymap u:$keymap_size",
            "bind %s %s_vpm zwlr_virtual_pointer_manager_v1 2" % (c, c),
            "req %s_vpm.create_virtual_pointer o:%s_seat new:vp" % (c, c),
            "roundtrip %s" % c)
        s.vc = c
    def chord(s, *keys):
        """press modifiers + key, release in reverse; modifiers sent explicitly
        (wlroots does not update a virtual keyboard's state from keys)"""
        mods = [k for k in keys if k in MOD]
        m = 0
        for k in keys:
            s.a("req vk.key u:%d u:%d u:1" % (s.ts(), KEY[k]))
            if k in MOD:
                m |= MOD[k]
                s.a("req vk.modifiers u:%d u:0 u:0 u:0" % m)
        for k in reversed(keys):
            s.a("req vk.key u:%d u:%d u:0" % (s.ts(), KEY[k]))
            if k in MOD:
                m &= ~MOD[k]
                s.a("req vk.modifiers u:%d u:0 u:0 u:0" % m)
        s.a("roundtrip %s" % s.vc)
    def move(s, x, y):
        s.a("req vp.motion_absolute u:%d u:%d u:%d u:1280 u:720" % (s.ts(), x, y),
            "req vp.frame")
    def btn(s, b, state):
        s.a("req vp.button u:%d u:%d u:%d" % (s.ts(), b, state), "req vp.frame")
    def click(s, x, y, b=272, n=1):
        s.move(x, y)
        for _ in range(n):
            s.btn(b, 1); s.btn(b, 0)
        s.a("roundtrip %s" % s.vc)
    def drag(s, x, y, x2, y2, b=272):
        s.move(x, y); s.btn(b, 1)
        s.a("roundtrip %s" % s.vc)
        for i in range(1, 5):
            s.move(x + (x2 - x) * i // 4, y + (y2 - y) * i // 4)
        s.btn(b, 0)
        s.a("roundtrip %s" % s.vc)
    def win(s, c, w, wd=400, ht=300, kbd=False, ptr=False):
        s.a("connect %s" % c, "bind %s %s_seat wl_seat 9" % (c, c))
        if kbd: s.a("req %s_seat.get_keyboard new:%s_kbd" % (c, c))
        if ptr: s.a("req %s_seat.get_pointer new:%s_ptr" % (c, c))
        sz = wd * ht * 4
        s.a("bind %s %s_wm xdg_wm_base 5" % (c, c), "bind %s %s_comp wl_compositor 6" % (c, c),
            "bind %s %s_shm wl_shm 2" % (c, c),
            "req %s_comp.create_surface new:%s" % (c, w),
            "req %s_wm.get_xdg_surface new:%s_xs o:%s" % (c, w, w),
            "req %s_xs.get_toplevel new:%s_t" % (w, w),
            'req %s_t.set_title s:"wlfz %s"' % (w, w),
            'req %s_t.set_app_id s:"wlfz.%s"' % (w, w),
            "req %s.commit" % w, "roundtrip %s" % c,
            "req %s_wm.pong u:$ev:%s_wm.ping.0" % (c, c),
            "req %s_xs.ack_configure u:$ev!:%s_xs.configure.0" % (w, w),
            "req %s_shm.create_pool new:%s_pool h:shm:%d:80 i:%d" % (c, w, sz, sz),
            "req %s_pool.create_buffer new:%s_buf i:0 i:%d i:%d i:%d u:1" % (w, w, wd, ht, wd * 4),
            "req %s.attach o:%s_buf i:0 i:0" % (w, w),
            "req %s.damage_buffer i:0 i:0 i:%d i:%d" % (w, wd, ht),
            "req %s.commit" % w, "roundtrip %s" % c)
    def ack(s, *ws):
        """ack the newest configure of each window (skip:stale if none came)"""
        for w in ws:
            c = s.owner[w]
            s.a("roundtrip %s" % c, "req %s_xs.ack_configure u:$ev!:%s_xs.configure.0" % (w, w),
                "req %s.commit" % w)
    def write(s):
        with open(os.path.join(OUT, s.name + ".wlfz"), "w") as f:
            f.write("\n".join(s.l) + "\n")

# 1: keybinds on two windows
p = P("labwc_keybind_window_actions",
      "virtual-keyboard chords for labwc keybinds on two toplevels: switcher, maximize, fullscreen, snap to edge and region, iconify, shade, decorations, always on top, omnipresent, workspaces, move/resize, magnifier, show desktop, close",
      ["xdg_toplevel.configure", "wl_keyboard.enter", "xdg_toplevel.close"])
p.owner = {"w0": "c0", "w1": "c1"}
p.vk()
p.win("c0", "w0", kbd=True); p.win("c1", "w1", kbd=True)
W = ("w0", "w1")
for keys in [("ALT", "TAB"), ("ALT", "SHIFT", "TAB"), ("META", "A"), ("META", "A"), ("META", "F"),
             ("META", "F"), ("META", "LEFT"), ("META", "RIGHT"), ("META", "UP"), ("META", "DOWN"),
             ("META", "U"), ("META", "Y"), ("META", "SHIFT", "LEFT"), ("META", "SHIFT", "RIGHT"),
             ("META", "SHIFT", "UP"), ("META", "R"), ("META", "M"), ("META", "E"), ("META", "J"),
             ("META", "S"), ("META", "S"), ("META", "B"), ("META", "B"), ("META", "T"), ("META", "T"),
             ("META", "O"), ("META", "SHIFT", "K2"), ("META", "K2"), ("META", "K1"),
             ("META", "SHIFT", "K1"), ("META", "O"), ("META", "I"), ("ALT", "TAB"),
             ("META", "Z"), ("META", "EQUAL"), ("META", "MINUS"), ("META", "Z"),
             ("META", "D"), ("META", "D"), ("META", "L"), ("META", "W"), ("META", "Q"),
             ("ALT", "F4")]:
    p.chord(*keys)
    if keys == ("META", "Z"):
        # let a magnified frame be drawn: labwc 0.20.3 asserts when ZoomIn
        # comes before the first one (see the README)
        p.a("wait 50")
    p.ack(*W)
p.write()

# 2: pointer on server-side decorations and menus
p = P("labwc_pointer_ssd_menus",
      "virtual pointer on labwc's server-side decorations and menus: maximize by keybind, titlebar double click, drag to unmaximize and move, border resize, titlebar buttons, window menu, root menu, keyboard menu navigation",
      ["wl_pointer.enter", "xdg_toplevel.configure"])
p.owner = {"w0": "c0", "w1": "c1"}
p.vk()
p.win("c0", "w0", ptr=True, kbd=True); p.win("c1", "w1", wd=300, ht=200, ptr=True)
p.chord("META", "A"); p.ack("w0", "w1")          # w1 maximized: titlebar along the top
p.click(600, 10, n=2); p.ack("w0", "w1")          # double click: unmaximize
p.chord("META", "A"); p.ack("w0", "w1")
p.drag(600, 10, 400, 300); p.ack("w0", "w1")      # drag maximized titlebar: unmaximize + move
p.chord("META", "E"); p.ack("w0", "w1")
p.drag(398, 300, 300, 200); p.ack("w0", "w1")     # around the left border: resize or move
p.click(640, 360, b=273); p.ack("w0", "w1")       # right click on a window or the desktop
p.chord("ESC"); p.ack("w0", "w1")
p.chord("META", "D"); p.ack("w0", "w1")           # show desktop
p.click(640, 360, b=273)                          # root menu
p.move(660, 380); p.move(660, 400); p.move(700, 450)
p.chord("DOWN"); p.chord("DOWN"); p.chord("RIGHT"); p.chord("ESC"); p.chord("ESC")
p.chord("META", "D"); p.ack("w0", "w1")
p.chord("ALT", "SPACE")                           # window menu by keybind
p.chord("DOWN"); p.chord("DOWN"); p.chord("ENTER"); p.ack("w0", "w1")
p.chord("META", "SPACE"); p.chord("UP"); p.chord("ESC")
p.chord("META", "A"); p.ack("w0", "w1")
for x in (1265, 1240, 1215):                      # titlebar buttons on a maximized window
    p.click(x, 12); p.ack("w0", "w1")
p.chord("META", "A"); p.ack("w0", "w1")
p.write()

# 3: outputs and workspaces
p = P("labwc_virtual_outputs_workspaces",
      "labwc VirtualOutputAdd/Remove, FocusOutput and MoveToOutput by keybind with toplevels, a layer surface and ext-workspace bound",
      ["zwlr_output_manager_v1.head", "ext_workspace_handle_v1.state", "xdg_toplevel.configure"])
p.owner = {"w0": "c0"}
p.vk()
p.a("connect c2", "bind c2 c2_ews ext_workspace_manager_v1 1", "bind c2 c2_xom zxdg_output_manager_v1 3",
    "bind c2 c2_opm zwlr_output_manager_v1 4", "roundtrip c2")
p.win("c0", "w0", kbd=True)
p.a("bind c0 c0_layer zwlr_layer_shell_v1 5", "req c0_comp.create_surface new:ls",
    'req c0_layer.get_layer_surface new:ls_l o:ls o:null u:2 s:"wlfz"',
    "req ls_l.set_size u:0 u:30", "req ls_l.set_anchor u:13", "req ls_l.set_exclusive_zone i:30",
    "req ls.commit", "roundtrip c0", "req ls_l.ack_configure u:$ev!:ls_l.configure.0",
    "req c0_shm.create_pool new:ls_pool h:shm:153600:80 i:153600",
    "req ls_pool.create_buffer new:ls_buf i:0 i:1280 i:30 i:5120 u:1",
    "req ls.attach o:ls_buf i:0 i:0", "req ls.commit", "roundtrip c0")
for keys in [("META", "V"), ("META", "N"), ("META", "SHIFT", "N"), ("META", "V"), ("META", "A"),
             ("META", "SHIFT", "N"), ("META", "N"), ("META", "K2"), ("META", "SHIFT", "V"),
             ("META", "K1"), ("META", "SHIFT", "V"), ("META", "F"), ("META", "SHIFT", "V"),
             ("META", "F"), ("META", "V"), ("META", "SHIFT", "N"), ("META", "SHIFT", "V")]:
    p.chord(*keys)
    p.ack("w0")
    p.a("roundtrip c2")
p.write()

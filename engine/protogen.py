"""Multi-step protocol flows for the mutator (fuzz.py --proto-weight).

Some protocol code only runs after several clients, input devices and the
compositor have each done their part in order, which random insertion of
single requests practically never achieves. A snippet here is one such
flow, done the way real clients do it:

  secctx   a sandbox engine (Flatpak-like) creates a wp_security_context_v1
           listener, sets its engine, app id and instance id, commits, and
           one or two sandboxed clients connect through it (`connect cN
           sec`): they see the compositor without its privileged globals
           and map windows; some disconnect, the context may be destroyed
  dnd      drag and drop between two clients' windows, started by a touch
           point or a held pointer button, with or without a drag icon;
           the target accepts, picks an action, receives and finishes, or
           the drag is cancelled (touch cancel, no accepted mime type)
  tabcur   a tablet tool comes into proximity over a window; the client
           sets the tool's cursor with wp_cursor_shape_v1 and with
           zwp_tablet_tool_v2.set_cursor, then the tool moves, taps, leaves
  fixes    wl_fixes.destroy_registry on a second registry of a client
  scopy    wlr-screencopy with overlay_cursor while a client cursor is on
           the output: copy, copy_with_damage waiting for damage that the
           cursor's motion causes, and output regions around it
  xsel     (X11 workers) the clipboard or primary selection across
           Xwayland: a Wayland source read by an X client (TARGETS, text,
           INCR for 64 KiB and more, with getprop/delprop), and an X owner
           (`x11 selown ... data=N [incr]`) read by a Wayland client
  xdnd     (X11 workers) a Wayland pointer drag over an X window, which
           answers XdndStatus, converts XdndSelection and sends
           XdndFinished

Input comes from the target (`proto_input(action, *args)` -> a ctl command,
or None when the build can't synthesize input; see targets/sway/protocmds.py);
flows that need input are only generated when it can. Windows that get input
attach a buffer of their configured size, so the surface covers the whole
window (a point in the window's content hits it). Buffers come from one 16
MiB pool per client with a stride of 10240 bytes, enough for the largest
real output a target config uses (2560x1600).

Every flow uses fresh clients (names no other op of the program uses) and
names under a fresh prefix, so it can be inserted anywhere. Requests that
are protocol errors are rare and deliberate (a context attribute set twice).

    g = ProtoGen(weight=2, globals=model.globals, input=proto_input, x11=True)
    g.mutate(prog, rng, mutator)              # one insertion, in place
    g.snippet(rng, kind, prefix, free, xfree) -> [Line]
"""
from __future__ import annotations

import re

from wlfz import Line, names_defined, quote


def sq(text):
    """A string argument of req."""
    return "s:" + quote(text)

CLIENTS = ("c0", "c1", "c2", "c3")
X11_CONNS = ("x0", "x1", "x2", "x3")

POOL = 16 << 20
STRIDE = 10240
FIRST = (200, 150)            # the buffer that maps a window, before its size is known

# (kind, weight, clients needed, needs input, needs x11, globals)
KINDS = [
    ("secctx", 3, 2, False, False, ["wp_security_context_manager_v1", "wl_compositor",
                                    "xdg_wm_base", "wl_shm"]),
    ("dnd", 4, 2, True, False, ["wl_data_device_manager", "wl_seat", "wl_compositor",
                                "xdg_wm_base", "wl_shm"]),
    ("tabcur", 3, 1, True, False, ["zwp_tablet_manager_v2", "wp_cursor_shape_manager_v1",
                                   "wl_seat", "wl_compositor", "xdg_wm_base", "wl_shm"]),
    ("fixes", 1, 1, False, False, ["wl_fixes"]),
    ("scopy", 3, 2, True, False, ["zwlr_screencopy_manager_v1", "wl_output", "wl_seat",
                                  "wl_compositor", "xdg_wm_base", "wl_shm"]),
    ("xsel", 6, 1, True, True, ["wl_data_device_manager", "wl_seat", "wl_compositor",
                                "xdg_wm_base", "wl_shm"]),
    ("xdnd", 3, 1, True, True, ["wl_data_device_manager", "wl_seat", "wl_compositor",
                                "xdg_wm_base", "wl_shm"]),
]

ENGINES = ["flatpak", "org.flatpak", "snap", "org.chromium.Chromium.sandbox"]
APP_IDS = ["org.mozilla.firefox", "org.gnome.Calculator", "com.example.App",
           "org.telegram.desktop", "io.mpv.Mpv"]
INSTANCES = ["1234567890", "2", "8c3e0f5d-6b4a-4a8e-9d1f-0123456789ab"]

MIMES = ["text/plain;charset=utf-8", "text/plain", "UTF8_STRING", "TEXT", "STRING",
         "text/html", "text/uri-list", "image/png", "application/x-wlfz"]
TEXT_MIMES = ["text/plain;charset=utf-8", "text/plain"]
# data sizes a source writes: empty, short text, a page, around and above
# one 64 KiB chunk (wlroots' Xwayland INCR threshold), a long document
SIZES = [0, 12, 300, 4000, 65535, 65536, 70000, 150000, 300000]
X_TARGETS = ["TARGETS", "TIMESTAMP", "UTF8_STRING", "TEXT", "STRING",
             "text/plain;charset=utf-8", "text/html", "MULTIPLE"]
DND_ACTIONS = [1, 2, 3, 7]        # copy, move, copy|move, +ask
TOOLS_FRESH = ["eraser", "mouse"]  # forgotten on proximity out: a new tool each time
TOOLS = ["pen", "brush", "pencil", "airbrush", "lens"]
# cursor shapes of wp_cursor_shape_device_v1 v1 (1..34) and v2 (35, 36)
SHAPES_V1 = list(range(1, 35))
SHAPES_V2 = [35, 36]

_X11_CONNECT_RE = re.compile(r"^x[0-3]$")


def _used_clients(prog):
    """Wayland clients and X connections any op of prog names."""
    wl, xc = set(), set()
    for l in prog.lines:
        if not l.is_op or not l.fields:
            continue
        if l.kind in ("connect", "disconnect", "bind", "bind!", "roundtrip", "dispatch",
                      "raw", "sendsize"):
            wl.add(l.fields[0])
        elif l.kind == "rawreq" and "#" in l.fields[0]:
            wl.add(l.fields[0].split("#")[0])
        elif l.kind == "x11":
            for t in l.fields[1:3]:
                if _X11_CONNECT_RE.match(t):
                    xc.add(t)
        elif l.kind == "req":
            m = re.match(r"^(c[0-3])_", l.fields[0])
            if m:
                wl.add(m.group(1))
    return wl, xc


def _prefix(prog):
    """pN_ such that no name in prog starts with it."""
    used = set()
    for l in prog.lines:
        for nm in names_defined(l):
            used.add(nm.split("_", 1)[0])
        if l.kind == "x11" and len(l.fields) > 2:
            used.add(l.fields[2].split("_", 1)[0])
    i = 0
    while "p%d" % i in used:
        i += 1
    return "p%d_" % i


class _P:
    """Lines of one snippet; names under one prefix."""

    def __init__(self, rng, gl, prefix, inp):
        self.rng, self.gl, self.p, self.inp = rng, gl, prefix, inp
        self.lines = []
        self.pools = {}
        self.globs = {}

    def n(self, base):
        return self.p + base

    def add(self, kind, *fields):
        self.lines.append(Line(kind, [str(f) for f in fields]))

    def req(self, *fields):
        self.add("req", *fields)

    def bind(self, c, base, iface, want):
        self.add("bind", c, self.n(base), iface, max(1, min(want, self.gl.get(iface, want))))
        return self.n(base)

    def glob(self, c, base, iface, want):
        """c's object of a global, bound on first use."""
        if (c, iface) not in self.globs:
            self.globs[(c, iface)] = self.bind(c, c + base, iface, want)
        return self.globs[(c, iface)]

    def rt(self, c, n=1):
        for _ in range(n):
            self.add("roundtrip", c)

    def wait(self, ms):
        self.add("wait", ms)

    def ctl(self, *action):
        cmd = self.inp(*action)
        self.add("ctl", quote(cmd))

    def x11(self, *fields):
        self.add("x11", *fields)

    def pool(self, c, shm):
        if c not in self.pools:
            pool = self.n(c + "pool")
            self.req("%s.create_pool" % shm, "new:" + pool, "h:shm:%d:80" % POOL, "i:%d" % POOL)
            self.pools[c] = pool
        return self.pools[c]


class Win:
    def __init__(self, c, surf, xs, tl, comp, shm):
        self.c, self.surf, self.xs, self.tl, self.comp, self.shm = c, surf, xs, tl, comp, shm
        self.nbuf = 0


class ProtoGen:
    def __init__(self, weight=0, globals=None, input=None, x11=False):
        self.weight = weight
        self.gl = dict(globals or {})
        self._inp = input
        self.x11 = x11

    def has_input(self):
        return bool(self._inp and self._inp("touch_up"))

    def kinds(self, nfree=4, nxfree=4):
        out = []
        for name, w, ncl, inp, x, gls in KINDS:
            if ncl > nfree or (inp and not self.has_input()) or (x and (not self.x11 or nxfree < 1)):
                continue
            if all(g in self.gl for g in gls):
                out.append((name, w))
        return out

    # -- entry point ----------------------------------------------------------

    def mutate(self, prog, rng, mut):
        """Insert one flow at a random op boundary of prog."""
        wl, xc = _used_clients(prog)
        free = [c for c in CLIENTS if c not in wl]
        xfree = [x for x in X11_CONNS if x not in xc]
        kinds = self.kinds(len(free), len(xfree))
        if not kinds:
            return
        kind = rng.choices([k for k, _ in kinds], weights=[w for _, w in kinds], k=1)[0]
        lines = self.snippet(rng, kind, _prefix(prog), free, xfree)
        if not lines:
            return
        at, _ = mut._pick_insert(prog)
        prog.lines[at:at] = lines

    def snippet(self, rng, kind, prefix, free, xfree=()):
        s = _P(rng, self.gl, prefix, self._inp)
        getattr(self, "_" + kind)(s, list(free), list(xfree))
        return s.lines

    # -- building blocks ------------------------------------------------------

    def _window(self, s, c, base, full=True, title=None):
        """A mapped xdg toplevel of client c. full: its buffer is then
        replaced by one of the configured size (so input anywhere in the
        window's content hits the surface)."""
        comp = s.glob(c, "comp", "wl_compositor", 6)
        shm = s.glob(c, "shm", "wl_shm", 1)
        wm = s.glob(c, "wm", "xdg_wm_base", 5)
        surf, xs, tl = s.n(base), s.n(base + "_xs"), s.n(base + "_tl")
        s.req("%s.create_surface" % comp, "new:" + surf)
        s.req("%s.get_xdg_surface" % wm, "new:" + xs, "o:" + surf)
        s.req("%s.get_toplevel" % xs, "new:" + tl)
        s.req("%s.set_title" % tl, sq(title or "wlfz " + base))
        s.req("%s.set_app_id" % tl, sq("org.wlfz." + base))
        s.req("%s.commit" % surf)
        s.rt(c)
        s.req("%s.ack_configure" % xs, "u:$ev!:%s.configure.0" % xs)
        pool = s.pool(c, shm)
        w = Win(c, surf, xs, tl, comp, shm)
        b = s.n(base + "_b0")
        s.req("%s.create_buffer" % pool, "new:" + b, "i:0", "i:%d" % FIRST[0], "i:%d" % FIRST[1],
              "i:%d" % STRIDE, "u:1")
        s.req("%s.attach" % surf, "o:" + b, "i:0", "i:0")
        s.req("%s.damage_buffer" % surf, "i:0", "i:0", "i:%d" % FIRST[0], "i:%d" % FIRST[1])
        s.req("%s.commit" % surf)
        s.rt(c)
        if full:
            self._resize(s, w)
        else:
            s.req("%s.ack_configure" % xs, "u:$ev!:%s.configure.0" % xs)
            s.req("%s.commit" % surf)
            s.rt(c)
        return w

    def _resize(self, s, w):
        """Ack the newest configure with a buffer of its size, as a client
        that draws at the size it's given (skipped if none came). sway
        shows a new layout once every resized window has acked (or its
        transaction timed out), so input only finds new windows after."""
        s.rt(w.c)
        w.nbuf += 1
        b = s.n("%s_b%d" % (w.surf[len(s.p):], w.nbuf))
        s.req("%s.ack_configure" % w.xs, "u:$ev!:%s.configure.0" % w.xs)
        s.req("%s.create_buffer" % s.pools[w.c], "new:" + b, "i:0",
              "i:$ev:%s.configure.0" % w.tl, "i:$ev:%s.configure.1" % w.tl, "i:%d" % STRIDE, "u:1")
        s.req("%s.attach" % w.surf, "o:" + b, "i:0", "i:0")
        s.req("%s.damage_buffer" % w.surf, "i:0", "i:0", "i:4096", "i:4096")
        s.req("%s.commit" % w.surf)
        s.rt(w.c)
        s.wait(10)
        s.rt(w.c)

    def _small_buffer(self, s, c, base, size):
        """A size x size buffer at the end of c's pool (icons, cursors)."""
        b = s.n(base)
        s.req("%s.create_buffer" % s.pools[c], "new:" + b, "i:%d" % (POOL - STRIDE * 64), "i:%d" % size,
              "i:%d" % size, "i:%d" % STRIDE, "u:0")
        return b

    def _icon(self, s, c, base, size):
        surf = s.n(base)
        b = self._small_buffer(s, c, base + "_b", size)
        s.req("%s.create_surface" % s.glob(c, "comp", "wl_compositor", 6), "new:" + surf)
        s.req("%s.attach" % surf, "o:" + b, "i:0", "i:0")
        s.req("%s.damage_buffer" % surf, "i:0", "i:0", "i:%d" % size, "i:%d" % size)
        s.req("%s.commit" % surf)
        return surf, b

    def _source(self, s, c, ddm, mimes, actions=None, ddm_v=3):
        src = s.n(c + "src%d" % len(s.lines))
        s.req("%s.create_data_source" % ddm, "new:" + src)
        for m in mimes:
            s.req("%s.offer" % src, sq(m))
        if actions is not None and min(ddm_v, self.gl.get("wl_data_device_manager", 3)) >= 3:
            s.req("%s.set_actions" % src, "u:%d" % actions)
        return src

    # -- flows ----------------------------------------------------------------

    def _secctx(self, s, free, xfree):
        rng = s.rng
        host, sand = free[0], free[1]
        s.add("connect", host)
        sm = s.bind(host, "secmgr", "wp_security_context_manager_v1", 1)
        ctx = s.n("ctx")
        s.req("%s.create_listener" % sm, "new:" + ctx, "h:listen_sock", "h:pipe_r")
        attrs = [("set_sandbox_engine", ENGINES), ("set_app_id", APP_IDS),
                 ("set_instance_id", INSTANCES)]
        rng.shuffle(attrs)
        for meth, vals in attrs[:rng.choice([0, 1, 2, 3, 3, 3])]:
            s.req("%s.%s" % (ctx, meth), sq(rng.choice(vals)))
        if rng.random() < 0.03:
            # deliberate: an attribute set twice is the already_set error
            s.req("%s.%s" % (ctx, attrs[0][0]), sq(rng.choice(attrs[0][1])))
        s.req("%s.commit" % ctx)
        if rng.random() < 0.3:
            s.req("%s.destroy" % ctx)        # the listener lives on
        s.rt(host)
        s.add("connect", sand, "sec")
        r = rng.random()
        if r < 0.6:
            self._window(s, sand, "sbw", full=False, title="sandboxed")
        if r >= 0.4 or rng.random() < 0.3:
            # what a sandboxed toolkit binds; privileged globals are hidden
            for short, iface, v in (("seat", "wl_seat", 9), ("out", "wl_output", 4),
                                    ("ddm", "wl_data_device_manager", 3),
                                    ("act", "xdg_activation_v1", 1),
                                    ("scm", "zwlr_screencopy_manager_v1", 3),
                                    ("dcm", "zwlr_data_control_manager_v1", 2),
                                    ("secm", "wp_security_context_manager_v1", 1)):
                if iface in self.gl and rng.random() < 0.5:
                    s.bind(sand, "sb_" + short, iface, v)
            s.rt(sand)
        if len(free) > 2 and rng.random() < 0.35:
            other = free[2]
            s.add("connect", other, "sec")
            self._window(s, other, "sbw2", full=False, title="sandboxed 2")
        if rng.random() < 0.3:
            s.add("disconnect", sand)
        if rng.random() < 0.2:
            s.req("%s.destroy" % sm)
            s.rt(host)

    def _dnd(self, s, free, xfree):
        rng = s.rng
        touch = rng.random() < 0.6
        src_c, dst_c = free[0], free[1]
        dev = "touch" if touch else "ptr"
        s.ctl("add", dev)
        ddm_v = rng.choice([3, 3, 3, 2])
        devs = {}
        for c in (dst_c, src_c):          # the target maps first: the source's window gets focus
            s.add("connect", c)
            seat = s.bind(c, c + "seat", "wl_seat", 9)
            ddm = s.bind(c, c + "ddm", "wl_data_device_manager", ddm_v)
            s.rt(c)
            inp = s.n(c + dev)
            s.req("%s.%s" % (seat, "get_touch" if touch else "get_pointer"), "new:" + inp)
            dd = s.n(c + "dd")
            s.req("%s.get_data_device" % ddm, "new:" + dd, "o:" + seat)
            devs[c] = (seat, ddm, inp, dd)
        wdst = self._window(s, dst_c, "dw")
        wsrc = self._window(s, src_c, "sw")
        self._resize(s, wdst)                  # the target was resized by the new window
        seat, ddm, inp, dd = devs[src_c]
        if touch:
            s.ctl("touch_down", ("focused", "content"))
        else:
            s.ctl("ptr_move", ("focused", "content"))
            s.ctl("ptr_press")
        s.rt(src_c, 2)
        size = rng.choice(SIZES[:5])
        s.add("sendsize", src_c, size)
        mimes = rng.sample(MIMES, rng.randint(1, 4))
        actions = rng.choice(DND_ACTIONS)
        src = self._source(s, src_c, ddm, mimes, actions, ddm_v)
        icon = "o:null"
        if rng.random() < 0.7:
            isurf, _ = self._icon(s, src_c, "icon", rng.choice([16, 32, 48]))
            icon = "o:" + isurf
        serial = "u:$ev:%s.%s.0" % (inp, "down" if touch else "button")
        s.req("%s.start_drag" % dd, "o:" + src, "o:" + wsrc.surf, icon, serial)
        s.rt(src_c)
        if icon != "o:null" and rng.random() < 0.4:
            # the icon changes while dragged (a drag-and-drop count badge)
            surf = icon[2:]
            b = self._small_buffer(s, src_c, "icon_b2", 24)
            s.req("%s.attach" % surf, "o:" + b, "i:0", "i:0")
            if self.gl.get("wl_compositor", 6) >= 5:
                s.req("%s.offset" % surf, "i:%d" % rng.choice([-8, 0, 4]), "i:%d" % rng.choice([-8, 0, 4]))
            s.req("%s.damage_buffer" % surf, "i:0", "i:0", "i:24", "i:24")
            s.req("%s.commit" % surf)
        move = "touch_motion" if touch else "ptr_move"
        targets = [("view", k, rgn) for k in (0, 1, 2) for rgn in ("content", "center", "title")]
        for _ in range(rng.randint(1, 3)):
            s.ctl(move, rng.choice(targets))
        s.ctl(move, ("view", 0, "center"))
        s.rt(dst_c)
        off = s.n("offer")
        _, dddm, _, ddd = devs[dst_c]
        s.add("name", off, "o:$ev:%s.enter.4" % ddd)
        accepted = rng.random() < 0.85
        mime = rng.choice(mimes)
        s.req("%s.accept" % off, "u:$ev:%s.enter.0" % ddd, sq(mime) if accepted else "s:null")
        # the target's actions share one with the source's and it prefers
        # one of those (else wlroots: invalid_action); a preferred ask is
        # resolved after the drop (else finish is invalid_finish)
        dv = min(ddm_v, self.gl.get("wl_data_device_manager", 3))
        pref = 0
        if dv >= 3:
            off_actions = rng.choice([a for a in (1, 2, 3, 7) if a & actions])
            common = off_actions & actions
            if rng.random() < 0.8:
                pref = rng.choice([b for b in (1, 2, 4) if b & common])
            s.req("%s.set_actions" % off, "u:%d" % off_actions, "u:%d" % pref)
        s.rt(dst_c)
        s.ctl(move, ("view", 0, rng.choice(["content", "center"])))
        s.rt(dst_c)
        s.rt(src_c)
        r = rng.random()
        if touch and r < 0.12:
            s.ctl("touch_cancel")
        elif r < 0.2:
            s.req("%s.destroy" % src)          # the source goes away mid-drag
            s.rt(src_c)
            s.ctl("touch_up" if touch else "ptr_release")
        else:
            s.ctl("touch_up" if touch else "ptr_release")
        s.rt(dst_c)
        if accepted:
            s.req("%s.receive" % off, sq(mime), "h:pipe_w")
            if dv >= 3 and rng.random() < 0.8:
                if pref == 4:
                    a = rng.choice([b for b in (1, 2) if b & common])
                    s.req("%s.set_actions" % off, "u:%d" % a, "u:%d" % a)
                s.req("%s.finish" % off)
        s.rt(dst_c)
        s.rt(src_c)
        s.rt(dst_c)
        s.req("%s.destroy" % off)
        s.rt(dst_c)

    def _tabcur(self, s, free, xfree):
        rng = s.rng
        c = free[0]
        s.add("connect", c)
        seat = s.bind(c, "seat", "wl_seat", 9)
        tm = s.bind(c, "tabmgr", "zwp_tablet_manager_v2", 1)
        csv = rng.choice([1, 2])
        csm = s.bind(c, "csm", "wp_cursor_shape_manager_v1", csv)
        tseat = s.n("tseat")
        s.req("%s.get_tablet_seat" % tm, "new:" + tseat, "o:" + seat)
        w = self._window(s, c, "tw")
        tool_t = rng.choice(TOOLS_FRESH * 3 + TOOLS)
        s.ctl("tool_in", tool_t, ("focused", "content"))
        s.rt(c, 2)
        tool = s.n("tool")
        s.add("name", tool, "o:$ev:%s.tool_added.0" % tseat)
        serial = "u:$ev:%s.proximity_in.0" % tool
        steps = rng.sample(["shape", "cursor", "shape2", "null", "move", "tap"], rng.randint(2, 5))
        cst = None
        cs = None
        for st in steps:
            if st in ("shape", "shape2"):
                if cst is None:
                    cst = s.n("cst")
                    s.req("%s.get_tablet_tool_v2" % csm, "new:" + cst, "o:" + tool)
                shapes = SHAPES_V1 + (SHAPES_V2 if csv >= 2 else [])
                s.req("%s.set_shape" % cst, serial, "u:%d" % rng.choice(shapes))
            elif st == "cursor":
                if cs is None:
                    cs, _ = self._icon(s, c, "tcs", rng.choice([24, 32, 48]))
                s.req("%s.set_cursor" % tool, serial, "o:" + cs, "i:%d" % rng.choice([0, 4, 12]),
                      "i:%d" % rng.choice([0, 4, 12]))
                if rng.random() < 0.4:
                    b = self._small_buffer(s, c, "tcs_b2", 16)
                    s.req("%s.attach" % cs, "o:" + b, "i:0", "i:0")
                    s.req("%s.damage_buffer" % cs, "i:0", "i:0", "i:16", "i:16")
                    s.req("%s.commit" % cs)
            elif st == "null":
                s.req("%s.set_cursor" % tool, serial, "o:null", "i:0", "i:0")
            elif st == "move":
                s.ctl("tool_move", tool_t, ("focused", rng.choice(["center", "title", "content"])))
            elif st == "tap":
                s.ctl("tool_down", tool_t)
                s.ctl("tool_up", tool_t)
            s.rt(c)
        if rng.random() < 0.25 and cst:
            s.req("%s.destroy" % cst)
        if rng.random() < 0.15:
            s.ctl("remove", "tablet")       # unplugged in proximity, the shape device outlives it
        else:
            s.ctl("tool_out", tool_t)
        s.rt(c)

    def _fixes(self, s, free, xfree):
        rng = s.rng
        c = free[0]
        s.add("connect", c)
        fx = s.bind(c, "fixes", "wl_fixes", 1)
        reg = s.n("reg")
        s.req("%s_display.get_registry" % c, "new:" + reg)
        if rng.random() < 0.7:
            s.rt(c)
        s.req("%s.destroy_registry" % fx, "o:" + reg)
        if rng.random() < 0.3:
            s.bind(c, "fxcomp", "wl_compositor", 6)
        if rng.random() < 0.2:
            # a client done binding destroys its own registry
            s.req("%s.destroy_registry" % fx, "o:%s_registry" % c)
        if rng.random() < 0.5:
            s.req("%s.destroy" % fx)
        s.rt(c)

    def _scopy(self, s, free, xfree):
        rng = s.rng
        pc, sc = free[0], free[1]
        s.ctl("add", "ptr")
        s.add("connect", pc)
        seat = s.bind(pc, "seat", "wl_seat", 9)
        s.rt(pc)
        ptr = s.n("ptr")
        s.req("%s.get_pointer" % seat, "new:" + ptr)
        self._window(s, pc, "cw")
        s.ctl("ptr_move", ("focused", rng.choice(["content", "center"])))
        s.rt(pc, 2)
        if rng.random() < 0.8:
            cs, _ = self._icon(s, pc, "cur", rng.choice([24, 32, 48]))
            s.req("%s.set_cursor" % ptr, "u:$ev:%s.enter.0" % ptr, "o:" + cs,
                  "i:%d" % rng.choice([0, 3, 12]), "i:%d" % rng.choice([0, 3, 12]))
            s.rt(pc)
        s.add("connect", sc)
        scv = min(rng.choice([3, 3, 2, 1]), self.gl.get("zwlr_screencopy_manager_v1", 3))
        scm = s.bind(sc, "scm", "zwlr_screencopy_manager_v1", scv)
        out = s.bind(sc, "out", "wl_output", 4)
        shm = s.bind(sc, "scshm", "wl_shm", 1)
        pool = s.pool(sc, shm)
        frames = []
        for i in range(rng.randint(1, 3)):
            f = s.n("f%d" % i)
            overlay = 1 if rng.random() < 0.8 else 0
            if rng.random() < 0.6:
                s.req("%s.capture_output" % scm, "new:" + f, "i:%d" % overlay, "o:" + out)
            else:
                x, y = rng.choice([(0, 0), (100, 50), (300, 200), (600, 400)])
                w, h = rng.choice([(64, 64), (200, 150), (400, 300), (1000, 700)])
                s.req("%s.capture_output_region" % scm, "new:" + f, "i:%d" % overlay, "o:" + out,
                      "i:%d" % x, "i:%d" % y, "i:%d" % w, "i:%d" % h)
            s.rt(sc)
            b = s.n("fb%d" % i)
            # $ev!: no buffer event (the frame failed), no buffer
            s.req("%s.create_buffer" % pool, "new:" + b, "i:0", "i:$ev!:%s.buffer.1" % f,
                  "i:$ev:%s.buffer.2" % f, "i:$ev:%s.buffer.3" % f, "u:$ev:%s.buffer.0" % f)
            dmg = scv >= 2 and rng.random() < 0.6
            s.req("%s.%s" % (f, "copy_with_damage" if dmg else "copy"), "o:" + b)
            s.rt(sc)
            frames.append(f)
            if dmg or rng.random() < 0.5:
                # damage: the cursor moves (the software cursor is drawn
                # into the output while the frame overlays it)
                if rng.random() < 0.5:
                    s.ctl("ptr_rel", rng.choice([-20, 5, 30]), rng.choice([-10, 5, 25]))
                else:
                    s.ctl("ptr_move", ("focused", rng.choice(["content", "center", "title"])))
                s.rt(pc)
                s.wait(rng.choice([5, 20, 40]))
            s.rt(sc)
        for f in frames:
            if rng.random() < 0.8:
                s.req("%s.destroy" % f)
        s.rt(sc)

    def _xsel(self, s, free, xfree):
        rng = s.rng
        c, x = free[0], xfree[0]
        prim = "zwp_primary_selection_device_manager_v1" in self.gl and rng.random() < 0.3
        sel = "PRIMARY" if prim else "CLIPBOARD"
        xw = s.n("xw")
        prop = s.n("SEL")
        s.ctl("add", "kbd")

        def wl_client():
            s.add("connect", c)
            seat = s.bind(c, "seat", "wl_seat", 9)
            if prim:
                dm = s.bind(c, "psm", "zwp_primary_selection_device_manager_v1", 1)
            else:
                dm = s.bind(c, "ddm", "wl_data_device_manager", 3)
            s.rt(c)
            kbd = s.n("kbd")
            s.req("%s.get_keyboard" % seat, "new:" + kbd)
            dd = s.n("dd")
            s.req("%s.get_device" % dm if prim else "%s.get_data_device" % dm, "new:" + dd, "o:" + seat)
            return dm, kbd, dd

        def x_window(focus):
            s.x11("connect", x)
            s.x11("create", x, xw, "root", 0, 0, rng.choice([300, 640]), rng.choice([200, 480]))
            s.x11("map", xw)
            s.x11("sync", x)
            if focus:
                s.x11("focus", xw)
                s.x11("sync", x)

        if rng.random() < 0.5:
            # a Wayland source, read by an X client
            dm, kbd, dd = wl_client()
            self._window(s, c, "selw", full=False)
            size = rng.choice(SIZES)
            s.add("sendsize", c, size)
            mimes = rng.sample(MIMES[:5], rng.randint(1, 3)) + \
                (rng.sample(MIMES[5:], 1) if rng.random() < 0.4 else [])
            src = s.n("src")
            s.req("%s.create_source" % dm if prim else "%s.create_data_source" % dm, "new:" + src)
            for m in mimes:
                s.req("%s.offer" % src, sq(m))
            s.req("%s.set_selection" % dd, "o:" + src, "u:$ev:%s.enter.0" % kbd)
            s.rt(c)
            # a paste goes to the focused window; wlroots denies the
            # selection to X clients without the focus
            x_window(True)
            for _ in range(rng.randint(1, 3)):
                tgt = rng.choice(X_TARGETS)
                s.x11("convsel", xw, sel, tgt, prop)
                s.x11("sync", x)
                s.rt(c)
                s.x11("sync", x)
                s.x11("getprop", xw, prop)
                if size >= 65536 and tgt not in ("TARGETS", "TIMESTAMP", "MULTIPLE"):
                    # INCR: each delete asks for the next chunk
                    for _ in range(rng.randint(1, 4)):
                        s.x11("delprop", xw, prop)
                        s.x11("sync", x)
                        s.rt(c)
                        s.x11("sync", x)
                        s.x11("getprop", xw, prop)
                s.x11("delprop", xw, prop)
            r = rng.random()
            if r < 0.2:
                s.req("%s.destroy" % src)
            elif r < 0.35:
                s.req("%s.set_selection" % dd, "o:null", "u:$ev:%s.enter.0" % kbd)
            s.rt(c)
            s.x11("sync", x)
        else:
            # an X owner, read by a Wayland client
            # wlroots takes an X selection only while an X window has the focus
            x_window(True)
            size = rng.choice(SIZES)
            opts = ["data=%d" % size] + (["incr"] if size > 65536 and rng.random() < 0.7 else [])
            s.x11("selown", x, sel, xw, *opts)
            s.x11("sync", x)
            s.x11("sync", x)
            dm, kbd, dd = wl_client()
            self._window(s, c, "selw", full=False)   # takes the focus: gets the selection
            s.rt(c)
            off = s.n("off")
            s.add("name", off, "o:$ev:%s.selection.0" % dd)
            s.req("%s.receive" % off, sq(rng.choice(TEXT_MIMES)), "h:pipe_w")
            s.rt(c)
            for _ in range(rng.randint(1, 4)):
                s.x11("sync", x)
                s.rt(c)
            r = rng.random()
            if r < 0.15:
                s.x11("selown", x, sel, "none")
                s.x11("sync", x)
                s.rt(c)
            elif r < 0.25:
                s.x11("destroy", xw)
                s.x11("sync", x)
                s.rt(c)
            s.req("%s.destroy" % off)
            s.rt(c)

    def _xdnd(self, s, free, xfree):
        rng = s.rng
        c, x = free[0], xfree[0]
        xw = s.n("xw")
        prop = s.n("DND")
        s.ctl("add", "ptr")
        s.x11("connect", x)
        s.x11("create", x, xw, "root", 0, 0, 640, 480)
        s.x11("prop", xw, "XdndAware", "ATOM", 32, 5)
        s.x11("map", xw)
        s.x11("sync", x)
        s.add("connect", c)
        seat = s.bind(c, "seat", "wl_seat", 9)
        ddm = s.bind(c, "ddm", "wl_data_device_manager", 3)
        s.rt(c)
        ptr = s.n("ptr")
        s.req("%s.get_pointer" % seat, "new:" + ptr)
        dd = s.n("dd")
        s.req("%s.get_data_device" % ddm, "new:" + dd, "o:" + seat)
        w = self._window(s, c, "dndw")
        s.ctl("ptr_move", ("focused", "content"))
        s.ctl("ptr_press")
        s.rt(c, 2)
        s.add("sendsize", c, rng.choice([12, 300, 70000]))
        mimes = rng.sample(MIMES, rng.randint(1, 5))
        src = self._source(s, c, ddm, mimes, rng.choice(DND_ACTIONS))
        s.req("%s.start_drag" % dd, "o:" + src, "o:" + w.surf, "o:null", "u:$ev:%s.button.0" % ptr)
        s.rt(c)
        # the X window mapped first: it is view 0, the source's window view 1
        for _ in range(rng.randint(0, 2)):
            s.ctl("ptr_move", ("view", rng.choice([0, 1]), rng.choice(["content", "center", "title"])))
        s.ctl("ptr_move", ("view", 0, "content"))
        s.x11("sync", x)
        accept = rng.random() < 0.8
        if accept:
            act = rng.choice(["XdndActionCopy", "XdndActionMove", "XdndActionAsk"])
            s.x11("msg", x, xw, "XdndStatus", "w:" + xw, 1, 0, 0, "a:" + act)
            s.x11("sync", x)
        # dropped on the X window, or back on the source's own window
        s.ctl("ptr_move", ("view", 0 if rng.random() < 0.85 else 1, "center"))
        s.ctl("ptr_release")
        s.x11("sync", x)
        s.rt(c)
        if accept:
            s.x11("convsel", xw, "XdndSelection", rng.choice(["UTF8_STRING", "TARGETS", "text/html"]),
                  prop)
            s.x11("sync", x)
            s.rt(c)
            s.x11("sync", x)
            s.x11("getprop", xw, prop)
            if rng.random() < 0.8:
                s.x11("msg", x, xw, "XdndFinished", "w:" + xw, 1, "a:XdndActionCopy")
            elif rng.random() < 0.5:
                s.x11("destroy", xw)      # the target goes away before finishing
            s.x11("sync", x)
        s.rt(c)

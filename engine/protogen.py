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
  vkmap    a virtual keyboard switches between an XKB keymap and
           NO_KEYMAP (and back) while a wl_keyboard of its seat, on its
           own client or another, stays live and syncs after each
           switch: the keymap delivery check (sway: kbd_keymap_stale)
           compares the formats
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

With xfer (fuzz.py --x11-xfer), X11 workers also get these; each but
xnodrag checks its data transfers (`xfercheck`):

  xfer     data transfers across Xwayland as slow or dying clients do
           them. An X owner (`selown ... data=N [incr] [stall=K|exit=K]`:
           it stops answering, or exits, after K INCR chunks) read by a
           Wayland client whose pipe may only be read later (`h:pipe_w_slow`
           until `drain`), the owner giving up the selection, destroying
           its window or closing mid-transfer. Or a Wayland source read by
           an X client from a child window, CLIPBOARD and PRIMARY on one
           window at once, the window's title changing mid-transfer, the
           requestor going away before the end
  xnodrag  a Wayland client starts a drag without a source (a drag within
           the client) right after an X window had the focus
  xseat    two seats (`seat seat1 attach`, a second keyboard and pointer):
           an X owner, a click on another X window with the second seat,
           the owner going away (with --x11-kill, the X server dying),
           then a data-control client reading the selection of each seat
           (`wl_seat@1`)

On GPU renderer runs whose globals advertise them, these flows also run:

  dmabuf   zwp_linux_dmabuf_v1 two-stage flow: first creates a valid
           `h:udmabuf` buffer (~90% udmabuf, 1-, 2-, and 3-plane formats,
           async `create` via `created` event and `create_immed`), attaches,
           damages and commits it on a mapped surface to reach rendering;
           then applies a single targeted mutation (plane index gaps,
           offset/stride limits, modifier, size mismatch, destroy buffer or
           params while committed, dmabuf<->shm swap, or viewport/transform)
  syncobj  wp_linux_drm_syncobj_manager_v1 explicit sync with real DRM
           sync objects (`h:syncobj[:PT]` + `syncobj_signal`, plus a small
           share of invalid fds): already signalled, signalled after commit,
           queued commits, shared acquire/release timeline, teardown while
           waiting (surface, timeline, syncobj surface, client), cursor
           surfaces, and udmabuf-backed buffers
  colorman wp_color_manager_v1 image descriptions and HDR metadata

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
    ("vkmap", 2, 1, False, False, ["zwp_virtual_keyboard_manager_v1", "wl_seat"]),
    ("scopy", 3, 2, True, False, ["zwlr_screencopy_manager_v1", "wl_output", "wl_seat",
                                  "wl_compositor", "xdg_wm_base", "wl_shm"]),
    ("wlsel", 4, 2, True, False, ["wl_data_device_manager", "wl_seat", "wl_compositor",
                                  "xdg_wm_base", "wl_shm"]),
    ("outmgr", 3, 1, False, False, ["zwlr_output_manager_v1"]),
    ("wlr_seat", 3, 2, True, False, ["ext_transient_seat_manager_v1", "wl_seat",
                                     "wl_compositor", "xdg_wm_base", "wl_shm"]),
    ("wlr_out", 3, 1, True, False, ["zwlr_layer_shell_v1", "wl_output", "wl_seat",
                                    "wl_compositor", "xdg_wm_base", "wl_shm"]),
    ("wlr_hotplug", 2, 1, True, False, ["wl_seat", "wl_compositor", "xdg_wm_base", "wl_shm"]),
    ("wlr_mgr", 2, 1, False, False, ["wl_compositor", "xdg_wm_base", "wl_shm", "wl_seat"]),
    ("shmfd", 2, 1, False, False, ["wl_compositor", "xdg_wm_base", "wl_shm"]),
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

# (kind, weight, clients needed, needs input, X connections needed, globals)
XFER_KINDS = [
    ("xfer", 12, 1, True, 1, ["wl_data_device_manager", "wl_seat", "wl_compositor",
                             "xdg_wm_base", "wl_shm"]),
    ("xnodrag", 2, 1, True, 1, ["wl_data_device_manager", "wl_seat", "wl_compositor",
                                "xdg_wm_base", "wl_shm"]),
    ("xseat", 2, 1, True, 2, ["wl_seat"]),
]
# GPU-renderer protocol flows, active automatically when their globals are
# in the worker's protocol model (pixman workers don't advertise them).
GPU_KINDS = [
    ("dmabuf", 3, 1, False, False, ["zwp_linux_dmabuf_v1", "wl_compositor",
                                    "xdg_wm_base", "wl_shm"]),
    ("syncobj", 3, 1, False, False, ["wp_linux_drm_syncobj_manager_v1", "wl_compositor",
                                     "xdg_wm_base", "wl_shm"]),
    ("colorman", 3, 1, False, False, ["wp_color_manager_v1", "wl_output", "wl_compositor",
                                      "xdg_wm_base", "wl_shm"]),
]
# Plausible DRM fourcc formats (fourcc, bytes_per_pixel, planes) and
# modifiers (modifier_hi, modifier_lo) for dmabuf params.
DMABUF_FORMATS = [
    (0x34325241, 4, 1),  # ARGB8888
    (0x34325258, 4, 1),  # XRGB8888
    (0x34324241, 4, 1),  # ABGR8888
    (0x34324258, 4, 1),  # XBGR8888
    (0x36314752, 2, 1),  # RGB565
    (0x30335241, 4, 1),  # ARGB2101010
    (0x30335258, 4, 1),  # XRGB2101010
    (0x48344241, 8, 1),  # ABGR16161616F
    (0x3231564e, 1, 2),  # NV12
    (0x30313050, 2, 2),  # P010
    (0x32315559, 1, 3),  # YUV420 (YU12, 3-plane)
]
DMABUF_MODS = [
    (0, 0),                      # DRM_FORMAT_MOD_LINEAR
    (0x00ffffff, 0xffffffff),    # DRM_FORMAT_MOD_INVALID
]
# Unsupported/vendor modifiers for Stage 2 modifier mutations (pass protocol
# checks, exercise EGL import failure paths).
DMABUF_BAD_MODS = [
    (0x02000000, 1),             # AMD vendor modifier
    (0x01000000, 1),             # Intel X-tiled
    (0, 1),                      # unknown non-linear modifier
]
DMABUF_SIZES = [(64, 64), (128, 128), (256, 256), (320, 240), (640, 480)]
DMABUF_MUTATIONS = (
    "plane_gap",
    "offset_stride_limit",
    "modifier",
    "size_mismatch",
    "destroy_committed",
    "swap_shm",
    "viewport_transform",
)


def _align256(n):
    return (n + 255) & ~255


def _page_align(n):
    return max(4096, (n + 4095) & ~4095)


def _dmabuf_planes(bpp, planes, bw, bh):
    """Per-plane (plane_idx, stride, size) with 256-byte aligned strides
    that GPU drivers accept for linear/implicit DMA-BUF import."""
    s0 = _align256(bw * bpp)
    out = [(0, s0, max(4096, s0 * bh))]
    if planes == 2:
        # NV12 / P010: interleaved chroma plane at half height
        s1 = _align256(bw * bpp)
        out.append((1, s1, max(4096, s1 * max(1, bh // 2))))
    elif planes == 3:
        # YU12 (YUV420): separate U and V planes at half width and height
        s1 = _align256(max(1, bw // 2) * bpp)
        sz1 = max(4096, s1 * max(1, bh // 2))
        out.append((1, s1, sz1))
        out.append((2, s1, sz1))
    return out


def _dmabuf_fd(fd_kind, size, fill):
    if fd_kind == "udmabuf":
        return "h:udmabuf:%d:%s" % (size, fill)
    if fd_kind == "pipe_r":
        return "h:pipe_r"
    return "h:shm:%d" % size
# CIE 1931 primaries scaled by 1e6 (sRGB/BT.709, Display P3, BT.2020)
CM_MASTERING_PRIMARIES = [
    (640000, 330000, 300000, 600000, 150000, 60000, 312700, 329000),
    (680000, 320000, 265000, 690000, 150000, 60000, 312700, 329000),
    (708000, 292000, 170000, 797000, 131000, 46000, 312700, 329000),
]
# (min_lum in 0.0001 cd/m^2, max_lum in cd/m^2)
CM_MASTERING_LUMINANCES = [(50, 1000), (100, 400), (500, 1000), (50, 4000)]
# what an X selection owner holds: a page, INCR (wlroots reads more than
# 64 KiB in chunks), a document filling a 64 KiB pipe and more
XFER_SIZES = [4000, 65535, 70000, 150000, 300000]
DATA_CONTROL = [("zwlr_data_control_manager_v1", 2), ("ext_data_control_manager_v1", 1)]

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
    def __init__(self, weight=0, globals=None, input=None, x11=False, xfer=False,
                 kill=False, dmabuf=False, syncobj=False):
        self.weight = weight
        self.gl = dict(globals or {})
        self._inp = input
        self.x11 = x11
        self.xfer = xfer
        self.kill = kill
        self.dmabuf = bool(dmabuf)
        self.syncobj = (bool(syncobj)
                        and "wp_linux_drm_syncobj_manager_v1" in self.gl)

    def has_input(self):
        return bool(self._inp and self._inp("touch_up"))

    def kinds(self, nfree=4, nxfree=4):
        out = []
        pool = KINDS + (XFER_KINDS if self.xfer else []) + GPU_KINDS
        for name, w, ncl, inp, x, gls in pool:
            if ncl > nfree or (inp and not self.has_input()) or (x and (not self.x11 or nxfree < x)):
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
            slow = rng.random() < 0.25
            s.req("%s.receive" % off, sq(mime), "h:pipe_w_slow" if slow else "h:pipe_w")
            if dv >= 3 and rng.random() < 0.8:
                if pref == 4:
                    a = rng.choice([b for b in (1, 2) if b & common])
                    s.req("%s.set_actions" % off, "u:%d" % a, "u:%d" % a)
                s.req("%s.finish" % off)
            if slow:
                s.rt(src_c)
                s.add("drain")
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

    def _vkmap(self, s, free, xfree):
        rng = s.rng
        vc = free[0]
        oc = free[1] if len(free) > 1 and rng.random() < 0.7 else vc
        s.add("connect", vc)
        vkm = s.glob(vc, "vkm", "zwp_virtual_keyboard_manager_v1", 1)
        vk = s.n("vk")
        s.req("%s.create_virtual_keyboard" % vkm, "o:" + s.glob(vc, "seat", "wl_seat", 9),
              "new:" + vk)
        s.req("%s.keymap" % vk, "u:1", "h:keymap", "u:$keymap_size")
        s.rt(vc)
        if oc != vc:
            s.add("connect", oc)
        s.req("%s.get_keyboard" % s.glob(oc, "seat", "wl_seat", 9), "new:" + s.n("kbd"))
        s.rt(oc)
        # NO_KEYMAP, then XKB, then sometimes more switches; keys only
        # while an XKB keymap is set
        for f in [0, 1] + [rng.choice((0, 1)) for _ in range(rng.randint(0, 2))]:
            if f:
                s.req("%s.keymap" % vk, "u:1", "h:keymap", "u:$keymap_size")
            else:
                s.req("%s.keymap" % vk, "u:0", "h:devnull", "u:0")
            s.rt(vc)
            if oc != vc:
                s.rt(oc)
            if f and rng.random() < 0.4:
                code = rng.choice((30, 31, 57))
                s.req("%s.key" % vk, "u:1", "u:%d" % code, "u:1")
                s.req("%s.key" % vk, "u:2", "u:%d" % code, "u:0")
                s.rt(vc)
        if rng.random() < 0.5:
            s.req("%s.destroy" % vk)
            s.rt(vc)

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

    def _wlsel(self, s, free, xfree):
        """Wayland-to-Wayland clipboard, primary selection, and data-control
        paste between two clients (available on all workers, no X11 needed)."""
        rng = s.rng
        src_c, dst_c = free[0], free[1]
        s.ctl("add", "ptr")
        has_prim = "zwp_primary_selection_device_manager_v1" in self.gl
        dcs = [(g, v) for g, v in DATA_CONTROL if g in self.gl]
        modes = ["clip", "clip"]
        if has_prim:
            modes.append("prim")
        if dcs:
            modes.append("dc")
        mode = rng.choice(modes)
        size = rng.choice(SIZES[:6])
        mimes = rng.sample(MIMES, rng.randint(1, 4))
        mime = rng.choice(mimes)
        slow = rng.random() < 0.25

        if mode == "dc":
            dc_iface, dc_ver = rng.choice(dcs)
            s.add("connect", src_c)
            s_seat = s.bind(src_c, "sseat", "wl_seat", 9)
            s_ddm = s.bind(src_c, "sddm", "wl_data_device_manager", 3)
            s.rt(src_c)
            s_ptr = s.n("sptr")
            s.req("%s.get_pointer" % s_seat, "new:" + s_ptr)
            s_dd = s.n("sdd")
            s.req("%s.get_data_device" % s_ddm, "new:" + s_dd, "o:" + s_seat)
            self._window(s, src_c, "sw")
            s.add("connect", dst_c)
            d_seat = s.bind(dst_c, "dseat", "wl_seat", 9)
            dcm = s.bind(dst_c, "dcm", dc_iface, dc_ver)
            s.rt(dst_c)
            dcd = s.n("dcd")
            s.req("%s.get_data_device" % dcm, "new:" + dcd, "o:" + d_seat)
            s.rt(dst_c)
            if rng.random() < 0.5:
                # Wayland client sets selection, data-control client reads it
                s.ctl("ptr_move", ("focused", "content"))
                s.ctl("ptr_press")
                s.ctl("ptr_release")
                s.rt(src_c, 2)
                s.add("sendsize", src_c, size)
                src = self._source(s, src_c, s_ddm, mimes)
                s.req("%s.set_selection" % s_dd, "o:" + src, "u:$ev:%s.button.0" % s_ptr)
                s.rt(src_c)
                s.rt(dst_c)
                off = s.n("dcoff")
                s.add("name", off, "o:$ev:%s.selection.0" % dcd)
                s.req("%s.receive" % off, sq(mime), "h:pipe_w_slow" if slow else "h:pipe_w")
                if rng.random() < 0.2:
                    s.req("%s.destroy" % src)
                s.rt(src_c)
                if slow:
                    s.add("drain")
                s.rt(dst_c)
                s.req("%s.destroy" % off)
            else:
                # data-control client sets selection, Wayland client reads it
                s.add("sendsize", dst_c, size)
                dcsrc = s.n("dcsrc")
                s.req("%s.create_data_source" % dcm, "new:" + dcsrc)
                for m in mimes:
                    s.req("%s.offer" % dcsrc, sq(m))
                s.req("%s.set_selection" % dcd, "o:" + dcsrc)
                s.rt(dst_c)
                s.ctl("ptr_move", ("focused", "content"))
                s.ctl("ptr_press")
                s.ctl("ptr_release")
                s.rt(src_c, 2)
                off = s.n("soff")
                s.add("name", off, "o:$ev:%s.selection.0" % s_dd)
                s.req("%s.receive" % off, sq(mime), "h:pipe_w_slow" if slow else "h:pipe_w")
                s.rt(dst_c)
                if slow:
                    s.add("drain")
                s.rt(src_c)
                s.req("%s.destroy" % off)
            s.rt(dst_c)
            s.rt(src_c)
            return

        prim = mode == "prim"
        devs = {}
        for c in (dst_c, src_c):
            s.add("connect", c)
            seat = s.bind(c, c + "seat", "wl_seat", 9)
            if prim:
                dm = s.bind(c, c + "psm", "zwp_primary_selection_device_manager_v1", 1)
            else:
                dm = s.bind(c, c + "ddm", "wl_data_device_manager", 3)
            s.rt(c)
            ptr = s.n(c + "ptr")
            s.req("%s.get_pointer" % seat, "new:" + ptr)
            dd = s.n(c + "dd")
            s.req("%s.%s" % (dm, "get_device" if prim else "get_data_device"),
                  "new:" + dd, "o:" + seat)
            devs[c] = (dm, ptr, dd)
        wdst = self._window(s, dst_c, "dw")
        self._window(s, src_c, "sw")
        self._resize(s, wdst)
        s_dm, s_ptr, s_dd = devs[src_c]
        d_dm, _, d_dd = devs[dst_c]
        s.ctl("ptr_move", ("focused", "content"))
        s.ctl("ptr_press")
        s.ctl("ptr_release")
        s.rt(src_c, 2)
        s.add("sendsize", src_c, size)
        if prim:
            src = s.n("psrc")
            s.req("%s.create_source" % s_dm, "new:" + src)
            for m in mimes:
                s.req("%s.offer" % src, sq(m))
        else:
            src = self._source(s, src_c, s_dm, mimes)
        s.req("%s.set_selection" % s_dd, "o:" + src, "u:$ev:%s.button.0" % s_ptr)
        s.rt(src_c)
        # click dst window so it receives keyboard focus + selection offer
        s.ctl("ptr_move", ("view", 0, "content"))
        s.ctl("ptr_press")
        s.ctl("ptr_release")
        s.rt(dst_c, 2)
        off = s.n("seloff")
        s.add("name", off, "o:$ev:%s.selection.0" % d_dd)
        s.req("%s.receive" % off, sq(mime), "h:pipe_w_slow" if slow else "h:pipe_w")
        r = rng.random()
        if r < 0.15:
            s.req("%s.destroy" % src)
        elif r < 0.25:
            s.add("disconnect", src_c)
        elif r < 0.35:
            s.req("%s.set_selection" % s_dd, "o:null", "u:$ev:%s.button.0" % s_ptr)
        if r >= 0.25 or r < 0.15:
            s.rt(src_c)
        if slow:
            s.add("drain")
        s.rt(dst_c)
        s.req("%s.destroy" % off)
        s.rt(dst_c)

    def _outmgr(self, s, free, xfree):
        """wlr-output-management test/apply flow with realistic modes, scales
        (<= 4), transforms, and positions."""
        rng = s.rng
        c = free[0]
        s.add("connect", c)
        omv = min(rng.choice([4, 4, 2]), self.gl.get("zwlr_output_manager_v1", 4))
        om = s.bind(c, "om", "zwlr_output_manager_v1", omv)
        s.rt(c)
        h0 = s.n("h0")
        s.add("name", h0, "o:$ev:%s.head.0" % om)
        m0 = s.n("m0")
        s.add("name", m0, "o:$ev:%s.mode.0" % h0)
        modes = [(1280, 800, 60000), (1366, 768, 60000), (1920, 1080, 60000),
                 (1920, 1080, 120000), (2560, 1440, 60000), (1024, 768, 75000)]
        scales = ["1", "1.25", "1.5", "2", "3", "4"]

        def configure(tag, apply_it):
            cfg = s.n("cfg_" + tag)
            s.req("%s.create_configuration" % om, "new:" + cfg, "u:$ev:%s.done.0" % om)
            ch = s.n("ch_" + tag)
            s.req("%s.enable_head" % cfg, "new:" + ch, "o:" + h0)
            if rng.random() < 0.4:
                s.req("%s.set_mode" % ch, "o:" + m0)
            else:
                w, h, hz = rng.choice(modes)
                s.req("%s.set_custom_mode" % ch, "i:%d" % w, "i:%d" % h, "i:%d" % hz)
            if rng.random() < 0.6:
                s.req("%s.set_scale" % ch, "f:" + rng.choice(scales))
            if rng.random() < 0.6:
                s.req("%s.set_transform" % ch, "i:%d" % rng.randint(0, 7))
            if rng.random() < 0.5:
                s.req("%s.set_position" % ch, "i:%d" % rng.choice([0, 1280, -1280]),
                      "i:%d" % rng.choice([0, 800]))
            if omv >= 4 and rng.random() < 0.4:
                s.req("%s.set_adaptive_sync" % ch, "u:%d" % rng.choice([0, 1]))
            s.req("%s.%s" % (cfg, "apply" if apply_it else "test"))
            s.rt(c)
            if rng.random() < 0.85:
                s.req("%s.destroy" % cfg)
                s.rt(c)

        if rng.random() < 0.45:
            configure("t", False)
        configure("a", True)
        if rng.random() < 0.3:
            # restore a clean baseline mode/transform/scale
            cfg = s.n("cfg_r")
            s.req("%s.create_configuration" % om, "new:" + cfg, "u:$ev:%s.done.0" % om)
            ch = s.n("ch_r")
            s.req("%s.enable_head" % cfg, "new:" + ch, "o:" + h0)
            s.req("%s.set_custom_mode" % ch, "i:1280", "i:800", "i:60000")
            s.req("%s.set_scale" % ch, "f:1")
            s.req("%s.set_transform" % ch, "i:0")
            s.req("%s.set_position" % ch, "i:0", "i:0")
            s.req("%s.apply" % cfg)
            s.rt(c)
            s.req("%s.destroy" % cfg)
        if rng.random() < 0.35:
            s.req("%s.stop" % om)
        s.rt(c)

    def _popup(self, s, c, wm, parent_xs, seat, serial, base):
        """Create and optionally grab an xdg_popup on parent_xs (or layer)."""
        comp = s.glob(c, "comp", "wl_compositor", 6)
        pos = s.n(base + "_pos")
        s.req("%s.create_positioner" % wm, "new:" + pos)
        s.req("%s.set_size" % pos, "i:120", "i:80")
        s.req("%s.set_anchor_rect" % pos, "i:10", "i:10", "i:40", "i:40")
        s.req("%s.set_anchor" % pos, "u:1")
        s.req("%s.set_gravity" % pos, "u:1")
        ps = s.n(base + "_s")
        pxs = s.n(base + "_xs")
        pop = s.n(base + "_pop")
        s.req("%s.create_surface" % comp, "new:" + ps)
        s.req("%s.get_xdg_surface" % wm, "new:" + pxs, "o:" + ps)
        s.req("%s.get_popup" % pxs, "new:" + pop,
              "o:" + parent_xs if parent_xs else "o:null", "o:" + pos)
        if seat and serial:
            s.req("%s.grab" % pop, "o:" + seat, serial)
        s.req("%s.commit" % ps)
        s.rt(c)
        s.req("%s.ack_configure" % pxs, "u:$ev!:%s.configure.0" % pxs)
        pb = self._small_buffer(s, c, base + "_b", 64)
        s.req("%s.attach" % ps, "o:" + pb, "i:0", "i:0")
        s.req("%s.damage_buffer" % ps, "i:0", "i:0", "i:64", "i:64")
        s.req("%s.commit" % ps)
        s.req("%s.destroy" % pos)
        return ps, pxs, pop

    def _wlr_seat(self, s, free, xfree):
        """wlroots seat lifetime/ordering: destroy a transient seat (or its
        manager/owner) while drag, popup grab, pointer constraint, shortcuts
        inhibitor, idle inhibitor, or tablet tool use is active."""
        rng = s.rng
        owner, cli = free[0], free[1]
        s.ctl("add", "ptr")
        s.ctl("add", "kbd")
        s.add("connect", owner)
        tsm = s.bind(owner, "tsm", "ext_transient_seat_manager_v1", 1)
        ts = s.n("ts")
        s.req("%s.create" % tsm, "new:" + ts)
        s.rt(owner, 2)
        vptr = None
        if "zwlr_virtual_pointer_manager_v1" in self.gl:
            otseat = s.n("otseat")
            s.add("bind", owner, otseat, "wl_seat@1", min(9, self.gl["wl_seat"]))
            vpm = s.bind(owner, "vpm", "zwlr_virtual_pointer_manager_v1",
                         min(2, self.gl["zwlr_virtual_pointer_manager_v1"]))
            vptr = s.n("vptr")
            s.req("%s.create_virtual_pointer" % vpm, "o:" + otseat, "new:" + vptr)
            s.rt(owner)

        s.add("connect", cli)
        seat0 = s.bind(cli, "seat0", "wl_seat", 9)
        tseat = s.n("tseat")
        s.add("bind", cli, tseat, "wl_seat@1", min(9, self.gl["wl_seat"]))
        s.rt(cli)
        w = self._window(s, cli, "sw")
        ptr0 = s.n("ptr0")
        s.req("%s.get_pointer" % seat0, "new:" + ptr0)
        tptr = None
        if vptr is not None:
            tptr = s.n("tptr")
            s.req("%s.get_pointer" % tseat, "new:" + tptr)
        s.rt(cli)
        s.ctl("ptr_move", ("focused", "content"))
        s.ctl("ptr_press")
        if vptr is not None:
            s.req("%s.motion_absolute" % vptr, "u:10", "u:100", "u:100", "u:200", "u:200")
            s.req("%s.button" % vptr, "u:11", "u:272", "u:1")
            s.req("%s.frame" % vptr)
            s.rt(owner)
        s.rt(cli, 2)

        cleanup = []
        mode = rng.choice(["constraint", "inhibitor", "tablet", "drag", "popup"])
        if mode == "constraint" and "zwp_pointer_constraints_v1" in self.gl:
            pc = s.bind(cli, "pc", "zwp_pointer_constraints_v1", 1)
            for tag, p in (("c0", ptr0), ("c1", tptr)):
                if p is None:
                    continue
                co = s.n(tag)
                meth = rng.choice(["lock_pointer", "confine_pointer"])
                s.req("%s.%s" % (pc, meth), "new:" + co, "o:" + w.surf, "o:" + p,
                      "o:null", "u:%d" % rng.choice([1, 2]))
                cleanup.append(co)
            if rng.random() < 0.4:
                s.req("%s.destroy" % pc)
        elif mode == "inhibitor":
            if "zwp_keyboard_shortcuts_inhibit_manager_v1" in self.gl:
                ksi = s.bind(cli, "ksi", "zwp_keyboard_shortcuts_inhibit_manager_v1", 1)
                for tag, st in (("si0", seat0), ("si1", tseat)):
                    inh = s.n(tag)
                    s.req("%s.inhibit_shortcuts" % ksi, "new:" + inh, "o:" + w.surf, "o:" + st)
                    cleanup.append(inh)
            if "zwp_idle_inhibit_manager_v1" in self.gl:
                ii = s.bind(cli, "ii", "zwp_idle_inhibit_manager_v1", 1)
                iinh = s.n("iinh")
                s.req("%s.create_inhibitor" % ii, "new:" + iinh, "o:" + w.surf)
                cleanup.append(iinh)
        elif mode == "tablet" and "zwp_tablet_manager_v2" in self.gl:
            s.ctl("add", "tablet")
            tm = s.bind(cli, "tm", "zwp_tablet_manager_v2", 1)
            ts0 = s.n("ts0")
            ts1 = s.n("ts1")
            s.req("%s.get_tablet_seat" % tm, "new:" + ts0, "o:" + seat0)
            s.req("%s.get_tablet_seat" % tm, "new:" + ts1, "o:" + tseat)
            s.ctl("tool_in", "pen", ("focused", "content"))
            s.ctl("tool_down", "pen")
            cleanup.extend([ts0, ts1])
        elif mode == "drag" and "wl_data_device_manager" in self.gl:
            ddm = s.bind(cli, "ddm", "wl_data_device_manager", 3)
            dd = s.n("dd")
            s.req("%s.get_data_device" % ddm, "new:" + dd, "o:" + tseat)
            src = self._source(s, cli, ddm, ["text/plain"])
            bref = tptr or ptr0
            s.req("%s.start_drag" % dd, "o:" + src, "o:" + w.surf, "o:null",
                  "u:$ev:%s.button.0" % bref)
            cleanup.extend([src, dd])
        elif mode == "popup":
            wm = s.glob(cli, "wm", "xdg_wm_base", 5)
            bref = tptr or ptr0
            ps, pxs, pop = self._popup(s, cli, wm, w.xs, tseat, "u:$ev:%s.button.0" % bref, "pop")
            cleanup.extend([pop, pxs, ps])
        s.rt(cli)

        # destroy the transient seat while objects referencing it are live
        act = rng.randrange(3)
        if act == 0:
            s.req("%s.destroy" % ts)
            s.rt(owner)
        elif act == 1:
            s.req("%s.destroy" % tsm)
            s.req("%s.destroy" % ts)
            s.rt(owner)
        else:
            s.add("disconnect", owner)
        s.ctl("ptr_move", ("focused", "center"))
        s.ctl("kbd_tap", "KEY_A")
        s.ctl("ptr_release")
        if mode == "tablet":
            s.ctl("tool_up", "pen")
            s.ctl("tool_out", "pen")
        s.rt(cli)
        for obj in cleanup:
            if rng.random() < 0.7:
                s.req("%s.destroy" % obj)
        s.rt(cli)

    def _wlr_out(self, s, free, xfree):
        """wlroots output lifetime/ordering: unplug or reconfigure an output
        during an active drag, popup grab, or mapped layer surface."""
        rng = s.rng
        c = free[0]
        s.ctl("add", "ptr")
        s.ctl("create_output")
        s.add("connect", c)
        seat = s.bind(c, "seat", "wl_seat", 9)
        out1 = s.n("out1")
        s.add("bind", c, out1, "wl_output@1", min(4, self.gl["wl_output"]))
        s.rt(c)
        ptr = s.n("ptr")
        s.req("%s.get_pointer" % seat, "new:" + ptr)
        w = self._window(s, c, "ow")
        wm = s.glob(c, "wm", "xdg_wm_base", 5)

        mode = rng.choice(["layer", "layer_popup", "drag", "popup"])
        ls = lsurf = pop = None
        if mode in ("layer", "layer_popup"):
            lsh = s.bind(c, "lsh", "zwlr_layer_shell_v1", min(5, self.gl["zwlr_layer_shell_v1"]))
            comp = s.glob(c, "comp", "wl_compositor", 6)
            lsurf = s.n("lsurf")
            ls = s.n("ls")
            s.req("%s.create_surface" % comp, "new:" + lsurf)
            s.req("%s.get_layer_surface" % lsh, "new:" + ls, "o:" + lsurf, "o:" + out1,
                  "u:%d" % rng.choice([2, 3]), sq("wlfz_layer"))
            s.req("%s.set_size" % ls, "u:200", "u:60")
            s.req("%s.set_anchor" % ls, "u:%d" % rng.choice([1, 5, 13, 15]))
            s.req("%s.set_exclusive_zone" % ls, "i:%d" % rng.choice([0, 30, -1]))
            s.req("%s.set_keyboard_interactivity" % ls, "u:%d" % rng.choice([0, 1, 2]))
            s.req("%s.commit" % lsurf)
            s.rt(c)
            s.req("%s.ack_configure" % ls, "u:$ev!:%s.configure.0" % ls)
            lb = self._small_buffer(s, c, "lb", 60)
            s.req("%s.attach" % lsurf, "o:" + lb, "i:0", "i:0")
            s.req("%s.damage_buffer" % lsurf, "i:0", "i:0", "i:60", "i:60")
            s.req("%s.commit" % lsurf)
            s.rt(c)
            if mode == "layer_popup":
                _, _, pop = self._popup(s, c, wm, None, None, None, "lpop")
                s.req("%s.get_popup" % ls, "o:" + pop)
                s.rt(c)
        elif mode == "drag" and "wl_data_device_manager" in self.gl:
            ddm = s.bind(c, "ddm", "wl_data_device_manager", 3)
            dd = s.n("dd")
            s.req("%s.get_data_device" % ddm, "new:" + dd, "o:" + seat)
            s.ctl("ptr_move", ("focused", "content"))
            s.ctl("ptr_press")
            s.rt(c, 2)
            src = self._source(s, c, ddm, ["text/plain"])
            s.req("%s.start_drag" % dd, "o:" + src, "o:" + w.surf, "o:null",
                  "u:$ev:%s.button.0" % ptr)
            s.rt(c)
        else:
            s.ctl("ptr_move", ("focused", "content"))
            s.ctl("ptr_press")
            s.rt(c, 2)
            _, _, pop = self._popup(s, c, wm, w.xs, seat, "u:$ev:%s.button.0" % ptr, "opop")

        # mid-operation output unplug or realistic reconfigure
        act = rng.randrange(4)
        if act < 2:
            s.ctl("output_unplug", "HEADLESS-2")
        elif act == 2:
            s.ctl("output_mode", "HEADLESS-2",
                  rng.choice(["1920x1080@60Hz", "1280x800@60Hz", "1024x768@75Hz"]))
            s.ctl("output_scale", "HEADLESS-2", rng.choice(["1", "1.5", "2"]))
        else:
            s.ctl("output_transform", "HEADLESS-1", rng.choice(["90", "180", "270", "normal"]))
        s.rt(c)
        if ls and rng.random() < 0.5:
            s.req("%s.set_size" % ls, "u:120", "u:40")
            s.req("%s.commit" % lsurf)
        if mode in ("drag", "popup"):
            s.ctl("ptr_move", ("focused", "center"))
            s.ctl("ptr_release")
        s.rt(c)
        if pop:
            s.req("%s.destroy" % pop)
        if ls:
            s.req("%s.destroy" % ls)
        s.rt(c)

    def _wlr_hotplug(self, s, free, xfree):
        """wlroots input hotplug mid-gesture or mid-drag: unplug and re-add
        pointer, touch, or tablet while a gesture or drag is active."""
        rng = s.rng
        c = free[0]
        mode = rng.choice(["swipe", "pinch", "hold", "ptr_drag", "touch_drag", "tablet"])
        dev = "touch" if mode == "touch_drag" else ("tablet" if mode == "tablet" else "ptr")
        s.ctl("add", dev)
        s.add("connect", c)
        seat = s.bind(c, "seat", "wl_seat", 9)
        s.rt(c)
        self._window(s, c, "hw")
        if mode in ("swipe", "pinch", "hold"):
            ptr = s.n("ptr")
            s.req("%s.get_pointer" % seat, "new:" + ptr)
            if "zwp_pointer_gestures_v1" in self.gl:
                pg = s.bind(c, "pg", "zwp_pointer_gestures_v1", min(3, self.gl["zwp_pointer_gestures_v1"]))
                g = s.n("gest")
                s.req("%s.get_%s_gesture" % (pg, mode), "new:" + g, "o:" + ptr)
            s.rt(c)
            s.ctl("ptr_move", ("focused", "content"))
            if mode == "swipe":
                s.ctl("swipe_begin", rng.choice([3, 4]))
                s.ctl("swipe_update", rng.choice([-40, 40]), rng.choice([-20, 20]))
            elif mode == "pinch":
                s.ctl("pinch_begin", rng.choice([2, 3]))
                s.ctl("pinch_update", 10, -10, "1.5", "15")
            else:
                s.ctl("hold_begin", rng.choice([1, 3]))
            s.rt(c)
            s.ctl("unplug", "ptr")
            s.rt(c)
            if rng.random() < 0.7:
                s.ctl("add", "ptr")
                if mode == "swipe":
                    s.ctl("swipe_end", rng.random() < 0.5)
                elif mode == "pinch":
                    s.ctl("pinch_end", rng.random() < 0.5)
                else:
                    s.ctl("hold_end", rng.random() < 0.5)
        elif mode == "ptr_drag":
            ptr = s.n("ptr")
            s.req("%s.get_pointer" % seat, "new:" + ptr)
            if "wl_data_device_manager" in self.gl:
                ddm = s.bind(c, "ddm", "wl_data_device_manager", 3)
                dd = s.n("dd")
                s.req("%s.get_data_device" % ddm, "new:" + dd, "o:" + seat)
            s.ctl("ptr_move", ("focused", "content"))
            s.ctl("ptr_press")
            s.rt(c, 2)
            s.ctl("unplug", "ptr")
            s.rt(c)
            s.ctl("add", "ptr")
            s.ctl("ptr_move", ("focused", "center"))
        elif mode == "touch_drag":
            tch = s.n("tch")
            s.req("%s.get_touch" % seat, "new:" + tch)
            s.rt(c)
            s.ctl("touch_down", ("focused", "content"))
            s.ctl("touch_motion", ("focused", "center"))
            s.rt(c)
            s.ctl("unplug", "touch")
            s.rt(c)
            s.ctl("add", "touch")
        else:
            if "zwp_tablet_manager_v2" in self.gl:
                tm = s.bind(c, "tm", "zwp_tablet_manager_v2", 1)
                ts = s.n("tseat")
                s.req("%s.get_tablet_seat" % tm, "new:" + ts, "o:" + seat)
            s.rt(c)
            s.ctl("tool_in", "pen", ("focused", "content"))
            s.ctl("tool_down", "pen")
            s.rt(c)
            s.ctl("unplug", "tablet")
            s.rt(c)
            s.ctl("add", "tablet")
        s.rt(c)

    def _wlr_mgr(self, s, free, xfree):
        """Protocol-manager destroy orderings in wlroots: destroy manager
        globals before child objects are used/destroyed, plus wl_fixes
        ack_global_remove when v2 is advertised."""
        rng = s.rng
        c = free[0]
        s.add("connect", c)
        seat = s.bind(c, "seat", "wl_seat", 9)
        s.rt(c)
        ptr = s.n("ptr")
        s.req("%s.get_pointer" % seat, "new:" + ptr)
        w = self._window(s, c, "mw", full=False)
        children = []
        if "zwp_pointer_constraints_v1" in self.gl and rng.random() < 0.7:
            pc = s.bind(c, "pc", "zwp_pointer_constraints_v1", 1)
            co = s.n("co")
            s.req("%s.lock_pointer" % pc, "new:" + co, "o:" + w.surf, "o:" + ptr, "o:null", "u:1")
            s.req("%s.destroy" % pc)     # manager destroyed while constraint lives
            children.append(("co", co))
        if "zwp_keyboard_shortcuts_inhibit_manager_v1" in self.gl and rng.random() < 0.7:
            ksi = s.bind(c, "ksi", "zwp_keyboard_shortcuts_inhibit_manager_v1", 1)
            inh = s.n("inh")
            s.req("%s.inhibit_shortcuts" % ksi, "new:" + inh, "o:" + w.surf, "o:" + seat)
            s.req("%s.destroy" % ksi)    # manager destroyed while inhibitor lives
            children.append(("inh", inh))
        if "zwp_idle_inhibit_manager_v1" in self.gl and rng.random() < 0.7:
            ii = s.bind(c, "ii", "zwp_idle_inhibit_manager_v1", 1)
            iinh = s.n("iinh")
            s.req("%s.create_inhibitor" % ii, "new:" + iinh, "o:" + w.surf)
            s.req("%s.destroy" % ii)     # manager destroyed while idle inhibitor lives
            children.append(("iinh", iinh))
        if "zwlr_layer_shell_v1" in self.gl and rng.random() < 0.6:
            lsh = s.bind(c, "lsh", "zwlr_layer_shell_v1", min(5, self.gl["zwlr_layer_shell_v1"]))
            comp = s.glob(c, "comp", "wl_compositor", 6)
            lsurf = s.n("mlsurf")
            ls = s.n("mls")
            s.req("%s.create_surface" % comp, "new:" + lsurf)
            s.req("%s.get_layer_surface" % lsh, "new:" + ls, "o:" + lsurf, "o:null", "u:2", sq("wlfz_mgr"))
            s.req("%s.set_size" % ls, "u:100", "u:40")
            s.req("%s.commit" % lsurf)
            s.req("%s.destroy" % lsh)    # layer shell destroyed before configure/commit
            children.append(("ls", ls))
        if "zwlr_output_manager_v1" in self.gl and rng.random() < 0.6:
            om = s.bind(c, "om", "zwlr_output_manager_v1", min(4, self.gl["zwlr_output_manager_v1"]))
            s.rt(c)
            cfg = s.n("mcfg")
            s.req("%s.create_configuration" % om, "new:" + cfg, "u:$ev:%s.done.0" % om)
            s.req("%s.stop" % om)        # manager stopped before cfg.destroy
            children.append(("cfg", cfg))
        if self.gl.get("wl_fixes", 0) >= 2 and rng.random() < 0.5:
            fx = s.bind(c, "fx", "wl_fixes", 2)
            s.req("%s.ack_global_remove" % fx, "o:%s_registry" % c,
                  "u:$ev:%s_registry.global_remove.0" % c)
            s.req("%s.destroy" % fx)
        s.rt(c)
        # use or destroy children after their managers are gone
        rng.shuffle(children)
        for kind, obj in children:
            if kind == "co" and rng.random() < 0.5:
                s.req("%s.set_cursor_position_hint" % obj, "f:20", "f:20")
            s.req("%s.destroy" % obj)
        s.rt(c)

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

        mode = rng.choice(["w2x", "x2w", "takeover"])
        if mode == "w2x":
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
        elif mode == "x2w":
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
        else:
            # selection handoff: Wayland owns -> X takes (XFixes owner change)
            # -> Wayland reads -> Wayland retakes while X owns -> X reads
            s.ctl("add", "ptr")
            dm, kbd, dd = wl_client()
            ptr = s.n("ptr")
            s.req("%s.get_pointer" % s.n("seat"), "new:" + ptr)
            self._window(s, c, "selw", full=True)
            size = rng.choice([12, 300, 4000])
            s.add("sendsize", c, size)
            src1 = s.n("src1")
            s.req("%s.create_source" % dm if prim else "%s.create_data_source" % dm, "new:" + src1)
            for m in TEXT_MIMES:
                s.req("%s.offer" % src1, sq(m))
            s.req("%s.set_selection" % dd, "o:" + src1, "u:$ev:%s.enter.0" % kbd)
            s.rt(c)
            # X takes ownership while Wayland owns it (proxy loses ownership)
            x_window(True)
            s.x11("selown", x, sel, xw, "data=%d" % rng.choice([32, 300, 4000]))
            s.x11("sync", x)
            s.x11("sync", x)
            s.rt(c)
            # Wayland focuses back, reads X's selection, then retakes it
            s.ctl("ptr_move", ("view", 0, "content"))
            s.ctl("ptr_press")
            s.ctl("ptr_release")
            s.rt(c, 2)
            off = s.n("off")
            s.add("name", off, "o:$ev:%s.selection.0" % dd)
            s.req("%s.receive" % off, sq(rng.choice(TEXT_MIMES)), "h:pipe_w")
            s.rt(c)
            s.x11("sync", x)
            s.rt(c)
            src2 = s.n("src2")
            s.req("%s.create_source" % dm if prim else "%s.create_data_source" % dm, "new:" + src2)
            for m in TEXT_MIMES:
                s.req("%s.offer" % src2, sq(m))
            s.req("%s.set_selection" % dd, "o:" + src2, "u:$ev:%s.button.0" % ptr)
            s.rt(c)
            # X receives SelectionClear, focuses and reads the new Wayland selection
            s.x11("focus", xw)
            s.x11("sync", x)
            s.x11("convsel", xw, sel, "UTF8_STRING", prop)
            s.x11("sync", x)
            s.rt(c)
            s.x11("sync", x)
            s.x11("getprop", xw, prop)
            s.req("%s.destroy" % off)
            s.rt(c)

    def _xdnd(self, s, free, xfree):
        rng = s.rng
        c, x = free[0], xfree[0]
        xw = s.n("xw")
        use_vp = "zwlr_virtual_pointer_manager_v1" in self.gl and rng.random() < 0.5
        if not use_vp:
            s.ctl("add", "ptr")
        # plan: normal drop (copy/move/ask/private), cancel (accept=0 / source destroy),
        # target destroyed or client killed mid-drag (drag_focus_destroy) or
        # post-drop before finish (drop_focus_destroy)
        plan = rng.choice(["drop", "drop", "drop", "cancel", "kill_drag", "kill_drop"])
        accept = 0 if (plan == "cancel" and rng.random() < 0.7) else 1
        xact = rng.choice(["copy", "move", "ask", "private"]) if accept else rng.choice(["none", "copy"])
        finish = 0 if plan == "kill_drop" else (1 if rng.random() < 0.85 else 0)
        s.x11("connect", x)
        s.x11("create", x, xw, "root", 0, 0, 640, 480)
        s.x11("dndtarget", x, xw, "accept=%d" % accept, "action=%s" % xact, "finish=%d" % finish)
        s.x11("map", xw)
        s.x11("sync", x)
        if use_vp:
            s.wait(50)
            s.x11("sync", x)
        s.add("connect", c)
        seat = s.bind(c, "seat", "wl_seat", 9)
        ddm = s.bind(c, "ddm", "wl_data_device_manager", 3)
        vptr = None
        if use_vp:
            vpm = s.bind(c, "vpm", "zwlr_virtual_pointer_manager_v1",
                         min(2, self.gl["zwlr_virtual_pointer_manager_v1"]))
            vptr = s.n("vptr")
            s.req("%s.create_virtual_pointer" % vpm, "o:" + seat, "new:" + vptr)
        s.rt(c)
        ptr = s.n("ptr")
        s.req("%s.get_pointer" % seat, "new:" + ptr)
        dd = s.n("dd")
        s.req("%s.get_data_device" % ddm, "new:" + dd, "o:" + seat)
        w = self._window(s, c, "dndw")
        # X window mapped first (left half: view 0), Wayland window second (right half: view 1)
        if use_vp:
            s.req("%s.motion_absolute" % vptr, "u:1", "u:960", "u:400", "u:1280", "u:800")
            s.req("%s.frame" % vptr)
            s.req("%s.button" % vptr, "u:2", "u:272", "u:1")
            s.req("%s.frame" % vptr)
        else:
            s.ctl("ptr_move", ("focused", "content"))
            s.ctl("ptr_press")
        s.rt(c, 2)
        size = rng.choice([12, 300, 70000])
        s.add("sendsize", c, size)
        mimes = rng.sample(MIMES, rng.randint(1, 5))
        src_actions = rng.choice([1, 2, 4, 3, 7])
        src = self._source(s, c, ddm, mimes, src_actions)
        s.req("%s.start_drag" % dd, "o:" + src, "o:" + w.surf, "o:null", "u:$ev:%s.button.0" % ptr)
        s.rt(c)
        if use_vp:
            s.req("%s.motion_absolute" % vptr, "u:3", "u:200", "u:400", "u:1280", "u:800")
            s.req("%s.frame" % vptr)
            if rng.random() < 0.4:
                s.req("%s.motion_absolute" % vptr, "u:4", "u:240", "u:420", "u:1280", "u:800")
                s.req("%s.frame" % vptr)
            s.rt(c)
        else:
            for _ in range(rng.randint(0, 2)):
                s.ctl("ptr_move", ("view", rng.choice([0, 1]), rng.choice(["content", "center", "title"])))
            s.ctl("ptr_move", ("view", 0, "content"))
        # x answers XdndEnter/XdndPosition with XdndStatus; second sync lets XWM handle it
        s.x11("sync", x)
        s.x11("sync", x)
        if plan == "kill_drag":
            # target window destroyed or X client dies mid-drag (drag_focus_destroy)
            r = rng.random()
            if r < 0.5:
                s.x11("destroy", xw)
                s.x11("sync", x)
            elif r < 0.8 or not (self.xfer and self.kill):
                s.x11("disconnect", x)
            else:
                s.x11("killclient", x, xw)
            s.rt(c)
        elif plan == "cancel" and accept == 1:
            s.req("%s.destroy" % src)
            s.rt(c)
        if use_vp:
            s.req("%s.button" % vptr, "u:5", "u:272", "u:0")
            s.req("%s.frame" % vptr)
            s.rt(c)
        else:
            s.ctl("ptr_release")
        if plan != "kill_drag":
            # x reads XdndDrop, calls ConvertSelection; c writes data; x reads SelectionNotify + sends XdndFinished
            s.x11("sync", x)
            s.rt(c)
            if plan == "kill_drop":
                r = rng.random()
                if r < 0.5:
                    s.x11("destroy", xw)
                    s.x11("sync", x)
                elif r < 0.8 or not (self.xfer and self.kill):
                    s.x11("disconnect", x)
                else:
                    s.x11("killclient", x, xw)
            else:
                rounds = 4 if size >= 65536 else 2
                for _ in range(rounds):
                    s.x11("sync", x)
                    s.rt(c)
        if use_vp:
            s.req("%s.destroy" % vptr)
        s.rt(c)

    # -- data transfers across Xwayland (xfer) --------------------------------

    def _xwin(self, s, x, base, focus=True):
        """A mapped X toplevel of connection x (focused: wlroots gives an X
        client the selection only while an X window has the focus)."""
        w = s.n(base)
        s.x11("connect", x)
        s.x11("create", x, w, "root", 0, 0, s.rng.choice([300, 640]), s.rng.choice([200, 480]))
        s.x11("map", w)
        s.x11("sync", x)
        if focus:
            s.x11("focus", w)
            s.x11("sync", x)
        return w

    def _wl_sel_client(self, s, c, ddm=True, psm=False):
        """A Wayland client with a keyboard and data devices -> (seat, kbd,
        {"CLIPBOARD": (manager, device), "PRIMARY": ...})."""
        s.add("connect", c)
        seat = s.bind(c, "seat", "wl_seat", 9)
        devs = {}
        if ddm:
            devs["CLIPBOARD"] = (s.bind(c, "ddm", "wl_data_device_manager", 3), s.n("dd"))
        if psm:
            devs["PRIMARY"] = (s.bind(c, "psm", "zwp_primary_selection_device_manager_v1", 1),
                               s.n("pd"))
        s.rt(c)
        kbd = s.n("kbd")
        s.req("%s.get_keyboard" % seat, "new:" + kbd)
        for sel, (dm, dd) in devs.items():
            s.req("%s.get_device" % dm if sel == "PRIMARY" else "%s.get_data_device" % dm,
                  "new:" + dd, "o:" + seat)
        return seat, kbd, devs

    def _xfer(self, s, free, xfree):
        s.add("xfercheck")
        s.ctl("add", "kbd")
        if s.rng.random() < 0.5:
            self._xfer_x2w(s, free[0], xfree[0])
        else:
            self._xfer_w2x(s, free[0], xfree[0])

    def _xfer_x2w(self, s, c, x):
        """An X owner read by a Wayland client: the owner may stop
        answering or exit mid-INCR, give up the selection, destroy its
        window or close; the reader may leave its pipe unread until it
        has painted (`drain`)."""
        rng = s.rng
        prim = "zwp_primary_selection_device_manager_v1" in self.gl and rng.random() < 0.3
        sel = "PRIMARY" if prim else "CLIPBOARD"
        xw = self._xwin(s, x, "xw")
        # what the owner does: answers in full (to a slow reader, or one
        # that reads as it comes), stops answering or exits mid-transfer
        # (stall=, exit=), or goes away itself (below)
        plan = rng.choice(["full", "full", "stop", "stop", "goes"])
        size = rng.choice(XFER_SIZES[2:] if plan == "full" else XFER_SIZES)
        incr = size > 65536 and rng.random() < 0.85
        opts = ["data=%d" % size] + (["incr"] if incr else [])
        stops = plan == "stop"
        if stops:
            k = rng.randint(0, 2) if incr else 0
            opts.append("%s=%d" % (rng.choice(["stall", "exit"]), k))
        s.x11("selown", x, sel, xw, *opts)
        s.x11("sync", x)
        s.x11("sync", x)
        _, _, devs = self._wl_sel_client(s, c, ddm=not prim, psm=prim)
        self._window(s, c, "selw", full=False)   # takes the focus: gets the selection
        s.rt(c)
        _, dd = devs[sel]
        off = s.n("off")
        s.add("name", off, "o:$ev:%s.selection.0" % dd)
        slow = rng.random() < (0.7 if plan == "full" else 0.4)
        s.req("%s.receive" % off, sq(rng.choice(TEXT_MIMES)),
              "h:pipe_w_slow" if slow else "h:pipe_w")
        s.rt(c)
        # a slow reader reads after a few frames: meanwhile the owner
        # (whose events are read at its syncs) sends what the pipe takes
        for _ in range(rng.randint(3, 8) if slow else rng.randint(1, 6)):
            s.x11("sync", x)
            s.rt(c)
        # a hung owner does nothing more; one that exits does it itself
        if plan == "goes":
            r = rng.random()
            if r < 0.25:
                s.x11("selown", x, sel, "none")
            elif r < 0.5:
                s.x11("destroy", xw)
            elif r < 0.85 or not self.kill:
                s.x11("disconnect", x)
            else:
                s.x11("killclient", x, xw)
            s.x11("sync", x)
            s.rt(c)
        if slow:
            s.wait(rng.choice([10, 50, 200]))
            s.add("drain")
            for _ in range(rng.randint(2, 5)):
                s.x11("sync", x)
                s.rt(c)
        s.req("%s.destroy" % off)
        s.rt(c)

    def _xfer_w2x(self, s, c, x):
        """A Wayland source read by an X client: from a child window (a
        toolkit's hidden selection window), CLIPBOARD and PRIMARY at once
        on one window, the window's title changing mid-transfer, the
        requestor going away before the end."""
        rng = s.rng
        both = "zwp_primary_selection_device_manager_v1" in self.gl and rng.random() < 0.4
        prim = not both and "zwp_primary_selection_device_manager_v1" in self.gl \
            and rng.random() < 0.2
        _, kbd, devs = self._wl_sel_client(s, c, ddm=not prim, psm=both or prim)
        self._window(s, c, "selw", full=False)
        size = rng.choice(XFER_SIZES[:1] + [65536] + XFER_SIZES[2:])
        s.add("sendsize", c, size)
        for sel, (dm, dd) in sorted(devs.items()):
            src = s.n("src" + sel[0])
            s.req("%s.create_source" % dm if sel == "PRIMARY" else "%s.create_data_source" % dm,
                  "new:" + src)
            for m in rng.sample(MIMES[:5], rng.randint(1, 3)):
                s.req("%s.offer" % src, sq(m))
            s.req("%s.set_selection" % dd, "o:" + src, "u:$ev:%s.enter.0" % kbd)
        s.rt(c)
        xw = self._xwin(s, x, "xw")
        req = xw
        if rng.random() < 0.4:
            req = s.n("ch")
            s.x11("create", x, req, xw, 5, 5, 20, 20)
            if rng.random() < 0.7:
                s.x11("map", req)
            s.x11("sync", x)
        sels = sorted(devs)
        props = {sel: s.n("P" + sel[0]) for sel in sels}
        tgt = rng.choice(["UTF8_STRING", "UTF8_STRING", "STRING", "TEXT",
                          "text/plain;charset=utf-8"])
        for sel in sels:
            s.x11("convsel", req, sel, tgt, props[sel])
        s.x11("sync", x)
        s.rt(c)
        s.x11("sync", x)
        n = rng.randint(1, 7)
        gone = rng.randint(0, n) if rng.random() < 0.25 else -1
        for i in range(n):
            for sel in sels:
                s.x11("getprop", req, props[sel])
            if rng.random() < 0.2:
                # the requestor's title changes while it reads (a terminal
                # showing the pasted command)
                title = sq("wlfz %s %d" % (s.p, i))
                if rng.random() < 0.5:
                    s.x11("prop", xw, "_NET_WM_NAME", "UTF8_STRING", 8, title)
                else:
                    s.x11("prop", req, "WM_NAME", "STRING", 8, title)
                s.x11("sync", x)
            if i == gone:
                r = rng.random()
                if r < 0.4 and req != xw:
                    s.x11("destroy", req)
                elif r < 0.7:
                    s.x11("destroy", xw)
                else:
                    s.x11("disconnect", x)
                s.x11("sync", x)
                s.rt(c)
                break
            for sel in sels:
                s.x11("delprop", req, props[sel])
            s.x11("sync", x)
            s.rt(c)
            s.x11("sync", x)
        s.rt(c)
        s.x11("sync", x)

    def _xnodrag(self, s, free, xfree):
        """A drag without a source (within the client), started by a
        Wayland client right after an X window had the focus."""
        rng = s.rng
        c, x = free[0], xfree[0]
        touch = rng.random() < 0.3
        dev = "touch" if touch else "ptr"
        s.ctl("add", dev)
        self._xwin(s, x, "xw")
        s.add("connect", c)
        seat = s.bind(c, "seat", "wl_seat", 9)
        ddm = s.bind(c, "ddm", "wl_data_device_manager", 3)
        s.rt(c)
        inp = s.n(dev)
        s.req("%s.%s" % (seat, "get_touch" if touch else "get_pointer"), "new:" + inp)
        dd = s.n("dd")
        s.req("%s.get_data_device" % ddm, "new:" + dd, "o:" + seat)
        w = self._window(s, c, "dw")
        if touch:
            s.ctl("touch_down", ("focused", "content"))
        else:
            s.ctl("ptr_move", ("focused", "content"))
            s.ctl("ptr_press")
        s.rt(c, 2)
        icon = "o:null"
        if rng.random() < 0.3:
            isurf, _ = self._icon(s, c, "icon", 32)
            icon = "o:" + isurf
        serial = "u:$ev:%s.%s.0" % (inp, "down" if touch else "button")
        s.req("%s.start_drag" % dd, "o:null", "o:" + w.surf, icon, serial)
        s.rt(c)
        move = "touch_motion" if touch else "ptr_move"
        # the X window mapped first: it is view 0
        for _ in range(rng.randint(0, 2)):
            s.ctl(move, ("view", rng.choice([0, 1]), rng.choice(["content", "center"])))
        s.ctl("touch_up" if touch else "ptr_release")
        s.x11("sync", x)
        s.rt(c)

    def _xseat(self, s, free, xfree):
        """Two seats: an X owner on the first, a click on another X window
        with the second seat's pointer, the owner going away (or the X
        server dying), then a data-control client reading each seat's
        selection."""
        rng = s.rng
        c, xa, xb = free[0], xfree[0], xfree[1]
        s.add("xfercheck")
        for d in ("kbd", "ptr", "kbd2", "ptr2"):
            s.ctl("add", d)
        for d in rng.sample(["ptr_1", "kbd_1"], rng.randint(1, 2)):
            s.ctl("seat_attach", "seat1", d)
        sel = "PRIMARY" if rng.random() < 0.2 else "CLIPBOARD"
        wa = self._xwin(s, xa, "xa")
        s.x11("selown", xa, sel, wa, "data=%d" % rng.choice(XFER_SIZES[:3]))
        s.x11("sync", xa)
        s.x11("sync", xa)
        wb = self._xwin(s, xb, "xb", focus=False)
        s.wait(50)
        s.x11("sync", xb)
        s.ctl("ptr2_click", ("view", 1, "center"))
        s.x11("sync", xb)
        s.x11("sync", xa)
        if rng.random() < 0.5:
            s.x11("disconnect", xb)
        else:
            s.x11("destroy", wb)
            s.x11("sync", xb)
        r = rng.random()
        if r < 0.4 and self.kill:
            s.wait(100)
            s.x11("sync", xa)
            s.x11("killserver", rng.choice(["kill", "segv"]))
        elif r < 0.6:
            s.x11("disconnect", xa)
        elif r < 0.75:
            s.x11("selown", xa, sel, "none")
            s.x11("sync", xa)
        dcs = [(g, v) for g, v in DATA_CONTROL if g in self.gl]
        if not dcs:
            return
        iface, ver = rng.choice(dcs)
        s.add("connect", c)
        seats = []
        for i in (0, 1):
            seats.append(s.n("s%d" % i))
            s.add("bind", c, seats[-1], "wl_seat@%d" % i, min(9, self.gl["wl_seat"]))
        dcm = s.bind(c, "dcm", iface, ver)
        s.rt(c)
        devs = []
        for i, st in enumerate(seats):
            dcd = s.n("dcd%d" % i)
            s.req("%s.get_data_device" % dcm, "new:" + dcd, "o:" + st)
            devs.append(dcd)
        s.rt(c, 2)
        ev = "primary_selection" if sel == "PRIMARY" else "selection"
        for i, dcd in enumerate(devs):
            off = s.n("dco%d" % i)
            s.add("name", off, "o:$ev:%s.%s.0" % (dcd, ev))
            s.req("%s.receive" % off, sq(rng.choice(TEXT_MIMES)), "h:pipe_w")
        s.rt(c, 2)

    # -- GPU renderer flows (dmabuf, syncobj, color management) ---------------

    def _dmabuf_add_planes(self, s, bp, plane_specs, fd_kind, fill, mhi, mlo, offset0=0):
        for pidx, stride, sz in plane_specs:
            off = offset0 if pidx == 0 else 0
            s.req("%s.add" % bp, _dmabuf_fd(fd_kind, sz + off, fill),
                  "u:%d" % pidx, "u:%d" % off, "u:%d" % stride,
                  "u:%d" % mhi, "u:%d" % mlo)

    def _dmabuf_create_and_commit(self, s, c, surf, bp, dbuf_base, bw, bh, fourcc,
                                  flags, immed, keep_bp=False, cb_base=None, wait_ms=25):
        """Create a wl_buffer from `bp` (via `create_immed` or async `create` +
        `created` event), attach, damage and commit it on `surf`."""
        dbuf = s.n(dbuf_base)
        if immed:
            s.req("%s.create_immed" % bp, "new:" + dbuf,
                  "i:%d" % bw, "i:%d" % bh, "u:%d" % fourcc, "u:%d" % flags)
        else:
            s.req("%s.create" % bp, "i:%d" % bw, "i:%d" % bh,
                  "u:%d" % fourcc, "u:%d" % flags)
            s.rt(c)
            s.add("name", dbuf, "o:$ev:%s.created.0" % bp)
        if not keep_bp:
            s.req("%s.destroy" % bp)
        s.req("%s.attach" % surf, "o:" + dbuf, "i:0", "i:0")
        s.req("%s.damage_buffer" % surf, "i:0", "i:0", "i:%d" % bw, "i:%d" % bh)
        if cb_base:
            s.req("%s.frame" % surf, "new:" + s.n(cb_base))
        s.req("%s.commit" % surf)
        s.rt(c)
        if wait_ms > 0:
            s.wait(wait_ms)
            s.rt(c)
        return dbuf

    def _dmabuf(self, s, free, xfree):
        """zwp_linux_dmabuf_v1: Stage 1 builds a valid DMA-BUF (~90%
        `h:udmabuf`, 1/2/3 planes, async `create` via `created` event or
        `create_immed`) and attaches, damages and commits it on a mapped
        surface so it reaches rendering. Stage 2 then mutates one field or
        lifecycle aspect on top of that rendering program."""
        rng = s.rng
        c = free[0]
        s.add("connect", c)
        max_ver = min(5, self.gl.get("zwp_linux_dmabuf_v1", 4))
        ver = min(rng.choice([2, 3]), max_ver) if (max_ver >= 4 and rng.random() < 0.1) else max_ver
        dmabuf = s.bind(c, "dmabuf", "zwp_linux_dmabuf_v1", ver)
        w = self._window(s, c, "dw", full=False)
        fbs = []
        if ver >= 4:
            dfb = s.n("dfb")
            s.req("%s.get_default_feedback" % dmabuf, "new:" + dfb)
            fbs.append(dfb)
            if rng.random() < 0.8:
                sfb = s.n("sfb")
                s.req("%s.get_surface_feedback" % dmabuf, "new:" + sfb, "o:" + w.surf)
                fbs.append(sfb)
            s.rt(c)

        # -- Stage 1: valid GPU buffer that reaches rendering --
        fourcc, bpp, planes = rng.choice(DMABUF_FORMATS)
        bw, bh = rng.choice(DMABUF_SIZES)
        mhi, mlo = rng.choice(DMABUF_MODS)
        fill = "3c" if fourcc == 0x48344241 else rng.choice(["44", "55", "66", "aa", "cc"])
        plane_specs = _dmabuf_planes(bpp, planes, bw, bh)
        use_udma = self.dmabuf and rng.random() < 0.9
        fd_kind = "udmabuf" if use_udma else rng.choice(["shm", "shm", "pipe_r"])
        mut = rng.choice(DMABUF_MUTATIONS) if (use_udma and rng.random() < 0.85) else None
        immed = ver >= 2 and rng.random() < 0.4
        keep_bp0 = (mut == "destroy_committed") and rng.random() < 0.45

        bp0 = s.n("bp0")
        s.req("%s.create_params" % dmabuf, "new:" + bp0)
        self._dmabuf_add_planes(s, bp0, plane_specs, fd_kind, fill, mhi, mlo)
        flags0 = rng.choice([0, 0, 1, 16]) if not use_udma else 0
        dbuf0 = self._dmabuf_create_and_commit(
            s, c, w.surf, bp0, "dbuf0", bw, bh, fourcc, flags0,
            immed=immed, keep_bp=keep_bp0, cb_base="cb0", wait_ms=25 if use_udma else 0)
        dbuf0_alive = True
        bp0_alive = keep_bp0

        # -- Stage 2: change exactly one thing on the rendering program --
        if mut == "plane_gap":
            bp1 = s.n("bp1")
            s.req("%s.create_params" % dmabuf, "new:" + bp1)
            s0, sz0 = plane_specs[0][1], plane_specs[0][2]
            sub = rng.choice(["gap_0_2", "no_plane0", "gap_0_1_3",
                              "idx_oob", "dup_plane", "zero_planes"])
            if sub == "gap_0_2":
                s.req("%s.add" % bp1, _dmabuf_fd("udmabuf", sz0, fill),
                      "u:0", "u:0", "u:%d" % s0, "u:%d" % mhi, "u:%d" % mlo)
                s.req("%s.add" % bp1, _dmabuf_fd("udmabuf", sz0, fill),
                      "u:2", "u:0", "u:%d" % s0, "u:%d" % mhi, "u:%d" % mlo)
                if rng.random() < 0.5:
                    s.req("%s.create" % bp1, "i:%d" % bw, "i:%d" % bh, "u:%d" % fourcc, "u:0")
            elif sub == "no_plane0":
                s.req("%s.add" % bp1, _dmabuf_fd("udmabuf", sz0, fill),
                      "u:1", "u:0", "u:%d" % s0, "u:%d" % mhi, "u:%d" % mlo)
                if rng.random() < 0.5:
                    s.req("%s.create" % bp1, "i:%d" % bw, "i:%d" % bh, "u:%d" % fourcc, "u:0")
            elif sub == "gap_0_1_3":
                for pidx in (0, 1, 3):
                    s.req("%s.add" % bp1, _dmabuf_fd("udmabuf", sz0, fill),
                          "u:%d" % pidx, "u:0", "u:%d" % s0, "u:%d" % mhi, "u:%d" % mlo)
                s.req("%s.create" % bp1, "i:%d" % bw, "i:%d" % bh, "u:%d" % fourcc, "u:0")
            elif sub == "idx_oob":
                s.req("%s.add" % bp1, _dmabuf_fd("udmabuf", sz0, fill),
                      "u:4", "u:0", "u:%d" % s0, "u:%d" % mhi, "u:%d" % mlo)
            elif sub == "dup_plane":
                for _ in range(2):
                    s.req("%s.add" % bp1, _dmabuf_fd("udmabuf", sz0, fill),
                          "u:0", "u:0", "u:%d" % s0, "u:%d" % mhi, "u:%d" % mlo)
            else:  # zero_planes
                s.req("%s.create" % bp1, "i:%d" % bw, "i:%d" % bh, "u:%d" % fourcc, "u:0")
            s.req("%s.destroy" % bp1)
            s.rt(c)

        elif mut == "offset_stride_limit":
            bp1 = s.n("bp1")
            s.req("%s.create_params" % dmabuf, "new:" + bp1)
            s0, sz0 = plane_specs[0][1], plane_specs[0][2]
            alloc0 = _page_align(sz0)
            sub = rng.choice([
                "off_stride_ovf", "off_height_ovf", "stride_zero",
                "off_gt_size", "off_stride_gt_size", "off_height_gt_size",
                "unaligned_stride", "nonzero_offset",
            ])
            if sub == "off_stride_ovf":
                p0_fd, p0_off, p0_st = sz0, 0xfffff000, 0x2000
            elif sub == "off_height_ovf":
                p0_fd, p0_off, p0_st = sz0, 0, (0xffffffff // bh) + 256
            elif sub == "stride_zero":
                p0_fd, p0_off, p0_st = sz0, 0, 0
            elif sub == "off_gt_size":
                p0_fd, p0_off, p0_st = sz0, alloc0 + 4096, s0
            elif sub == "off_stride_gt_size":
                p0_fd, p0_off, p0_st = sz0, alloc0 - 64, s0
            elif sub == "off_height_gt_size":
                p0_fd, p0_off, p0_st = sz0, 4096, s0
            elif sub == "unaligned_stride":
                p0_st = bw * bpp + 4
                p0_fd, p0_off = max(4096, p0_st * bh), 0
            else:  # nonzero_offset
                p0_off, p0_st, p0_fd = 4096, s0, sz0 + 4096
            s.req("%s.add" % bp1, _dmabuf_fd("udmabuf", p0_fd, fill),
                  "u:0", "u:%d" % p0_off, "u:%d" % p0_st, "u:%d" % mhi, "u:%d" % mlo)
            for pidx, stride, sz in plane_specs[1:]:
                s.req("%s.add" % bp1, _dmabuf_fd("udmabuf", sz, fill),
                      "u:%d" % pidx, "u:0", "u:%d" % stride, "u:%d" % mhi, "u:%d" % mlo)
            if sub in ("unaligned_stride", "nonzero_offset"):
                dbuf1 = self._dmabuf_create_and_commit(
                    s, c, w.surf, bp1, "dbuf1", bw, bh, fourcc, 0,
                    immed=(ver >= 2 and rng.random() < 0.5), cb_base="cb1", wait_ms=20)
                s.req("%s.destroy" % dbuf1)
            else:
                s.req("%s.create" % bp1, "i:%d" % bw, "i:%d" % bh, "u:%d" % fourcc, "u:0")
                s.req("%s.destroy" % bp1)
                s.rt(c)

        elif mut == "modifier":
            bp1 = s.n("bp1")
            s.req("%s.create_params" % dmabuf, "new:" + bp1)
            choices = ["flip_valid", "unsupported"] + (["mismatch_planes"] if planes > 1 else [])
            sub = rng.choice(choices)
            if sub == "mismatch_planes":
                alt_hi, alt_lo = DMABUF_MODS[1] if (mhi, mlo) == DMABUF_MODS[0] else DMABUF_MODS[0]
                pidx0, st0, sz0 = plane_specs[0]
                pidx1, st1, sz1 = plane_specs[1]
                s.req("%s.add" % bp1, _dmabuf_fd("udmabuf", sz0, fill),
                      "u:%d" % pidx0, "u:0", "u:%d" % st0, "u:%d" % mhi, "u:%d" % mlo)
                s.req("%s.add" % bp1, _dmabuf_fd("udmabuf", sz1, fill),
                      "u:%d" % pidx1, "u:0", "u:%d" % st1, "u:%d" % alt_hi, "u:%d" % alt_lo)
                s.req("%s.destroy" % bp1)
                s.rt(c)
            else:
                if sub == "flip_valid":
                    nhi, nlo = DMABUF_MODS[1] if (mhi, mlo) == DMABUF_MODS[0] else DMABUF_MODS[0]
                else:
                    nhi, nlo = rng.choice(DMABUF_BAD_MODS)
                self._dmabuf_add_planes(s, bp1, plane_specs, "udmabuf", fill, nhi, nlo)
                dbuf1 = self._dmabuf_create_and_commit(
                    s, c, w.surf, bp1, "dbuf1", bw, bh, fourcc, 0,
                    immed=(ver >= 2 and rng.random() < 0.5), cb_base="cb1", wait_ms=20)
                s.req("%s.destroy" % dbuf1)

        elif mut == "size_mismatch":
            bp1 = s.n("bp1")
            s.req("%s.create_params" % dmabuf, "new:" + bp1)
            self._dmabuf_add_planes(s, bp1, plane_specs, "udmabuf", fill, mhi, mlo)
            s0, sz0 = plane_specs[0][1], plane_specs[0][2]
            alloc0 = _page_align(sz0)
            sub = rng.choice(["tall", "wide", "zero_neg", "crop"])
            if sub == "tall":
                mw, mh = bw, (alloc0 // s0) + 2
                s.req("%s.create" % bp1, "i:%d" % mw, "i:%d" % mh, "u:%d" % fourcc, "u:0")
                s.req("%s.destroy" % bp1)
                s.rt(c)
            elif sub == "zero_neg":
                mw, mh = rng.choice([(0, bh), (bw, 0), (-1, bh), (bw, -1)])
                s.req("%s.create" % bp1, "i:%d" % mw, "i:%d" % mh, "u:%d" % fourcc, "u:0")
                s.req("%s.destroy" % bp1)
                s.rt(c)
            else:
                mw, mh = (bw * 2, bh) if sub == "wide" else (max(32, bw // 2), max(32, bh // 2))
                dbuf1 = self._dmabuf_create_and_commit(
                    s, c, w.surf, bp1, "dbuf1", mw, mh, fourcc, 0,
                    immed=(ver >= 2 and rng.random() < 0.5), cb_base="cb1", wait_ms=20)
                s.req("%s.destroy" % dbuf1)

        elif mut == "destroy_committed":
            if bp0_alive:
                if rng.random() < 0.35:
                    # reuse already-used params (ALREADY_USED in add or create)
                    if rng.random() < 0.5:
                        s0, sz0 = plane_specs[0][1], plane_specs[0][2]
                        s.req("%s.add" % bp0, _dmabuf_fd("udmabuf", sz0, fill),
                              "u:0", "u:0", "u:%d" % s0, "u:%d" % mhi, "u:%d" % mlo)
                    else:
                        s.req("%s.create" % bp0, "i:%d" % bw, "i:%d" % bh,
                              "u:%d" % fourcc, "u:0")
                s.req("%s.destroy" % bp0)
                bp0_alive = False
                s.rt(c)
            elif rng.random() < 0.35:
                # destroy unused params with planes added while dbuf0 stays committed
                bp1 = s.n("bp1")
                s.req("%s.create_params" % dmabuf, "new:" + bp1)
                self._dmabuf_add_planes(s, bp1, plane_specs, "udmabuf", fill, mhi, mlo)
                s.req("%s.destroy" % bp1)
                s.rt(c)
            # destroy wl_buffer while still committed on w.surf, then re-commit damage
            s.req("%s.destroy" % dbuf0)
            dbuf0_alive = False
            s.rt(c)
            s.req("%s.damage_buffer" % w.surf, "i:0", "i:0", "i:%d" % bw, "i:%d" % bh)
            s.req("%s.commit" % w.surf)
            s.rt(c)
            s.wait(20)
            s.rt(c)

        elif mut == "swap_shm":
            sbuf = s.n("sbuf")
            s.req("%s.create_buffer" % s.pools[c], "new:" + sbuf, "i:0",
                  "i:%d" % bw, "i:%d" % bh, "i:%d" % STRIDE, "u:1")
            s.req("%s.attach" % w.surf, "o:" + sbuf, "i:0", "i:0")
            s.req("%s.damage_buffer" % w.surf, "i:0", "i:0", "i:%d" % bw, "i:%d" % bh)
            s.req("%s.commit" % w.surf)
            s.rt(c)
            s.wait(20)
            s.rt(c)
            if rng.random() < 0.5:
                # swap back to the existing dmabuf (exercises buffer/texture reuse)
                s.req("%s.attach" % w.surf, "o:" + dbuf0, "i:0", "i:0")
                s.req("%s.damage_buffer" % w.surf, "i:0", "i:0", "i:%d" % bw, "i:%d" % bh)
                s.req("%s.commit" % w.surf)
                s.rt(c)
                s.wait(20)
                s.rt(c)
            else:
                # swap to a second dmabuf of a different format
                alt_fmts = [f for f in DMABUF_FORMATS if f[0] != fourcc]
                f2, bpp2, pl2 = rng.choice(alt_fmts)
                fill2 = "3c" if f2 == 0x48344241 else "99"
                bp1 = s.n("bp1")
                s.req("%s.create_params" % dmabuf, "new:" + bp1)
                self._dmabuf_add_planes(s, bp1, _dmabuf_planes(bpp2, pl2, bw, bh),
                                        "udmabuf", fill2, mhi, mlo)
                dbuf1 = self._dmabuf_create_and_commit(
                    s, c, w.surf, bp1, "dbuf1", bw, bh, f2, 0,
                    immed=(ver >= 2 and rng.random() < 0.5), cb_base="cb1", wait_ms=20)
                s.req("%s.destroy" % dbuf1)
            s.req("%s.destroy" % sbuf)

        elif mut == "viewport_transform":
            tr = rng.choice([1, 2, 3, 4, 5, 6, 7])
            sc = rng.choice([1, 1, 2])
            s.req("%s.set_buffer_transform" % w.surf, "i:%d" % tr)
            if sc > 1:
                s.req("%s.set_buffer_scale" % w.surf, "i:%d" % sc)
            vp = None
            if "wp_viewporter" in self.gl:
                vpm = s.glob(c, "vpm", "wp_viewporter", 1)
                vp = s.n("vp")
                s.req("%s.get_viewport" % vpm, "new:" + vp, "o:" + w.surf)
                side = min(bw, bh) // sc
                s.req("%s.set_source" % vp, "f:4", "f:4",
                      "f:%d" % (side - 8), "f:%d" % (side - 8))
                dw, dh = rng.choice([(64, 64), (160, 120), (256, 192), (320, 200)])
                s.req("%s.set_destination" % vp, "i:%d" % dw, "i:%d" % dh)
            s.req("%s.damage_buffer" % w.surf, "i:0", "i:0", "i:%d" % bw, "i:%d" % bh)
            s.req("%s.frame" % w.surf, "new:" + s.n("cb1"))
            s.req("%s.commit" % w.surf)
            s.rt(c)
            s.wait(25)
            s.rt(c)
            if vp:
                s.req("%s.destroy" % vp)

        if bp0_alive:
            s.req("%s.destroy" % bp0)
        if dbuf0_alive:
            s.req("%s.destroy" % dbuf0)
        for fb in fbs:
            s.req("%s.destroy" % fb)
        s.req("%s.destroy" % dmabuf)
        s.rt(c)

    def _syncobj_buf(self, s, c, base, use_dmabuf):
        """Allocate a buffer for an explicit-sync commit: udmabuf-backed
        dmabuf (when enabled) or a shm buffer from the client's pool."""
        rng = s.rng
        if use_dmabuf:
            dmabuf = s.glob(c, "dmabuf", "zwp_linux_dmabuf_v1", 4)
            bp = s.n(base + "_bp")
            db = s.n(base)
            bw, bh = rng.choice([(64, 64), (128, 128)])
            fourcc = rng.choice([0x34325241, 0x34325258])  # ARGB8888, XRGB8888
            stride = bw * 4
            sz = stride * bh
            s.req("%s.create_params" % dmabuf, "new:" + bp)
            s.req("%s.add" % bp, "h:udmabuf:%d:80" % sz, "u:0", "u:0",
                  "u:%d" % stride, "u:0", "u:0")
            s.req("%s.create_immed" % bp, "new:" + db,
                  "i:%d" % bw, "i:%d" % bh, "u:%d" % fourcc, "u:0")
            s.req("%s.destroy" % bp)
            return db, bw, bh
        b = s.n(base)
        s.req("%s.create_buffer" % s.pools[c], "new:" + b, "i:0",
              "i:%d" % FIRST[0], "i:%d" % FIRST[1], "i:%d" % STRIDE, "u:1")
        return b, FIRST[0], FIRST[1]

    def _syncobj_commit(self, s, surf, so, tl_acq, p_acq, tl_rel, p_rel, buf, bw, bh):
        """Set acquire/release points, attach buffer, damage and commit."""
        s.req("%s.set_acquire_point" % so, "o:" + tl_acq,
              "u:%d" % ((p_acq >> 32) & 0xffffffff), "u:%d" % (p_acq & 0xffffffff))
        s.req("%s.set_release_point" % so, "o:" + tl_rel,
              "u:%d" % ((p_rel >> 32) & 0xffffffff), "u:%d" % (p_rel & 0xffffffff))
        s.req("%s.attach" % surf, "o:" + buf, "i:0", "i:0")
        s.req("%s.damage_buffer" % surf, "i:0", "i:0", "i:%d" % bw, "i:%d" % bh)
        s.req("%s.commit" % surf)

    def _syncobj(self, s, free, xfree):
        """wp_linux_drm_syncobj_manager_v1: per-surface explicit-sync flows
        using real DRM syncobj timelines (when enabled) plus a small share
        of invalid timeline imports. Covers already-signalled acquire,
        unsignalled acquire later signalled via `syncobj_signal`, teardown
        of surface/timeline/syncobj-surface/client while the compositor
        waits, shared acquire/release timeline, multiple queued commits,
        cursor-surface syncobj release, and udmabuf-backed buffers."""
        rng = s.rng
        c = free[0]
        s.add("connect", c)
        mgr = s.bind(c, "syncmgr", "wp_linux_drm_syncobj_manager_v1", 1)
        can_dma = self.dmabuf and ("zwp_linux_dmabuf_v1" in self.gl)
        # Small share of invalid timeline imports (or fallback when no render node)
        if not self.syncobj or rng.random() < 0.12:
            w = self._window(s, c, "sw", full=False)
            so = s.n("so")
            s.req("%s.get_surface" % mgr, "new:" + so, "o:" + w.surf)
            s.req("%s.damage_buffer" % w.surf, "i:0", "i:0", "i:64", "i:64")
            s.req("%s.commit" % w.surf)
            s.rt(c)
            if rng.random() < 0.35:
                s.req("%s.destroy" % w.tl)
                s.req("%s.destroy" % w.xs)
                s.req("%s.destroy" % w.surf)
                s.rt(c)
                s.req("%s.destroy" % so)
                s.req("%s.destroy" % mgr)
                s.rt(c)
                return
            tl = s.n("tl")
            s.req("%s.import_timeline" % mgr, "new:" + tl, rng.choice(["h:shm:4096", "h:devnull"]))
            p_acq = rng.choice([1, 2, 4, 8])
            p_rel = p_acq + rng.choice([1, 2, 4])
            b, bw, bh = self._syncobj_buf(s, c, "sb", False)
            self._syncobj_commit(s, w.surf, so, tl, p_acq, tl, p_rel, b, bw, bh)
            s.rt(c)
            s.req("%s.destroy" % tl)
            s.req("%s.destroy" % so)
            s.req("%s.destroy" % mgr)
            s.rt(c)
            return

        use_dma = can_dma and rng.random() < 0.65
        scenario = rng.choices(
            ["signalled", "signal_later", "queued", "wait_destroy", "edge"],
            weights=[3, 3, 3, 4, 2], k=1)[0]

        if scenario == "edge" and self.has_input() and "wl_seat" in self.gl and rng.random() < 0.55:
            # Cursor surface with explicit sync: exercises
            # wlr_linux_drm_syncobj_v1_state_signal_release_with_buffer
            s.ctl("add", "ptr")
            seat = s.bind(c, "seat", "wl_seat", min(9, self.gl["wl_seat"]))
            s.rt(c)
            ptr = s.n("ptr")
            s.req("%s.get_pointer" % seat, "new:" + ptr)
            w = self._window(s, c, "sw", full=True)
            s.ctl("ptr_move", ("focused", "center"))
            s.rt(c, 2)
            cs = s.n("csurf")
            cso = s.n("cso")
            s.req("%s.create_surface" % w.comp, "new:" + cs)
            s.req("%s.get_surface" % mgr, "new:" + cso, "o:" + cs)
            tl_a = s.n("ctl_a")
            tl_r = s.n("ctl_r")
            s.req("%s.import_timeline" % mgr, "new:" + tl_a, "h:syncobj:1")
            s.req("%s.import_timeline" % mgr, "new:" + tl_r, "h:syncobj")
            cb1, bw1, bh1 = self._syncobj_buf(s, c, "cb1", use_dma)
            self._syncobj_commit(s, cs, cso, tl_a, 1, tl_r, 1, cb1, bw1, bh1)
            s.req("%s.set_cursor" % ptr, "u:$ev:%s.enter.0" % ptr, "o:" + cs, "i:0", "i:0")
            s.rt(c)
            s.wait(20)
            cb2, bw2, bh2 = self._syncobj_buf(s, c, "cb2", False)
            self._syncobj_commit(s, cs, cso, tl_a, 1, tl_r, 2, cb2, bw2, bh2)
            s.rt(c)
            s.wait(20)
            s.req("%s.set_cursor" % ptr, "u:$ev:%s.enter.0" % ptr, "o:null", "i:0", "i:0")
            s.req("%s.destroy" % cb1)
            s.req("%s.destroy" % cb2)
            s.req("%s.destroy" % tl_a)
            s.req("%s.destroy" % tl_r)
            s.req("%s.destroy" % cso)
            s.req("%s.destroy" % cs)
            s.req("%s.destroy" % ptr)
            s.req("%s.destroy" % mgr)
            s.rt(c)
            return

        w = self._window(s, c, "sw", full=False)
        so = s.n("so")
        s.req("%s.get_surface" % mgr, "new:" + so, "o:" + w.surf)
        if rng.random() < 0.25:
            # buffer-less commit with a syncobj surface attached is valid
            s.req("%s.damage_buffer" % w.surf, "i:0", "i:0", "i:64", "i:64")
            s.req("%s.commit" % w.surf)
            s.rt(c)
            if rng.random() < 0.5:
                s.req("%s.destroy" % so)
                s.rt(c)
                so = s.n("so2")
                s.req("%s.get_surface" % mgr, "new:" + so, "o:" + w.surf)
                s.rt(c)

        if scenario == "signalled":
            same = rng.random() < 0.5
            hi = (1 << 32) if rng.random() < 0.15 else 0
            p1 = hi + rng.choice([1, 2, 4])
            p2 = p1 + rng.choice([2, 4])
            tl_a = s.n("tl_a")
            s.req("%s.import_timeline" % mgr, "new:" + tl_a, "h:syncobj:%d" % p2)
            if same:
                tl_r = tl_a
                r1, r2 = p1 + 1, p2 + 1
            else:
                tl_r = s.n("tl_r")
                s.req("%s.import_timeline" % mgr, "new:" + tl_r, "h:syncobj")
                r1, r2 = 1, 2
            b1, bw1, bh1 = self._syncobj_buf(s, c, "sb1", use_dma)
            self._syncobj_commit(s, w.surf, so, tl_a, p1, tl_r, r1, b1, bw1, bh1)
            s.rt(c)
            s.wait(25)
            # Second commit replaces the first buffer so release_merger signals
            b2, bw2, bh2 = self._syncobj_buf(s, c, "sb2", can_dma and not use_dma)
            self._syncobj_commit(s, w.surf, so, tl_a, p2, tl_r, r2, b2, bw2, bh2)
            s.rt(c)
            s.wait(25)
            s.req("%s.destroy" % b1)
            s.req("%s.destroy" % b2)
            s.req("%s.destroy" % tl_a)
            if not same:
                s.req("%s.destroy" % tl_r)
            s.req("%s.destroy" % so)
            s.req("%s.destroy" % mgr)
            s.rt(c)
            return

        if scenario == "signal_later":
            same = rng.random() < 0.5
            tl_a = s.n("tl_a")
            s.req("%s.import_timeline" % mgr, "new:" + tl_a, "h:syncobj")
            if same:
                tl_r = tl_a
                p_acq, p_rel = 2, 3
            else:
                tl_r = s.n("tl_r")
                s.req("%s.import_timeline" % mgr, "new:" + tl_r, "h:syncobj")
                p_acq, p_rel = 1, 1
            b1, bw1, bh1 = self._syncobj_buf(s, c, "sb1", use_dma)
            self._syncobj_commit(s, w.surf, so, tl_a, p_acq, tl_r, p_rel, b1, bw1, bh1)
            s.rt(c)
            # Optionally destroy timeline object before signalling kernel syncobj
            tl_destroyed = rng.random() < 0.25
            if tl_destroyed:
                s.req("%s.destroy" % tl_a)
                s.rt(c)
            s.add("syncobj_signal", tl_a, p_acq)
            s.rt(c)
            s.wait(25)
            if not tl_destroyed:
                # Follow up with a second buffer so first release_merger unrefs
                p_acq2 = p_rel + 1 if same else p_acq + 1
                p_rel2 = p_acq2 + 1
                b2, bw2, bh2 = self._syncobj_buf(s, c, "sb2", use_dma)
                self._syncobj_commit(s, w.surf, so, tl_a, p_acq2, tl_r, p_rel2, b2, bw2, bh2)
                s.rt(c)
                s.add("syncobj_signal", tl_a, p_acq2)
                s.rt(c)
                s.wait(25)
                s.req("%s.destroy" % b2)
                s.req("%s.destroy" % tl_a)
            if not same:
                s.req("%s.destroy" % tl_r)
            s.req("%s.destroy" % b1)
            s.req("%s.destroy" % so)
            s.req("%s.destroy" % mgr)
            s.rt(c)
            return

        if scenario == "queued":
            same = rng.random() < 0.6
            tl_a = s.n("tl_a")
            s.req("%s.import_timeline" % mgr, "new:" + tl_a, "h:syncobj")
            if same:
                tl_r = tl_a
            else:
                tl_r = s.n("tl_r")
                s.req("%s.import_timeline" % mgr, "new:" + tl_r, "h:syncobj")
            n_commits = rng.randint(2, 4)
            acq_pts = []
            bufs = []
            for i in range(n_commits):
                pa = (2 * i + 1) if same else (i + 1)
                pr = (2 * i + 2) if same else (i + 1)
                acq_pts.append(pa)
                bi, bwi, bhi = self._syncobj_buf(s, c, "qb%d" % i,
                                                 can_dma and (use_dma if i % 2 == 0 else rng.random() < 0.5))
                bufs.append(bi)
                self._syncobj_commit(s, w.surf, so, tl_a, pa, tl_r, pr, bi, bwi, bhi)
            s.rt(c)
            mode = rng.choice(["step", "jump", "partial"])
            if mode == "step":
                for pa in acq_pts:
                    s.add("syncobj_signal", tl_a, pa)
                    s.rt(c)
            elif mode == "jump":
                # Signalling the highest point releases all queued waiters at once
                s.add("syncobj_signal", tl_a, acq_pts[-1])
                s.rt(c)
            else:
                # Signal only the first commit, leaving the rest queued at teardown
                s.add("syncobj_signal", tl_a, acq_pts[0])
                s.rt(c)
            s.wait(25)
            for bi in bufs:
                s.req("%s.destroy" % bi)
            s.req("%s.destroy" % tl_a)
            if not same:
                s.req("%s.destroy" % tl_r)
            s.req("%s.destroy" % so)
            s.req("%s.destroy" % mgr)
            s.rt(c)
            return

        if scenario == "wait_destroy":
            same = rng.random() < 0.5
            tl_a = s.n("tl_a")
            s.req("%s.import_timeline" % mgr, "new:" + tl_a, "h:syncobj")
            if same:
                tl_r = tl_a
                pa1, pr1, pa2, pr2 = 1, 2, 3, 4
            else:
                tl_r = s.n("tl_r")
                s.req("%s.import_timeline" % mgr, "new:" + tl_r, "h:syncobj")
                pa1, pr1, pa2, pr2 = 1, 1, 2, 2
            b1, bw1, bh1 = self._syncobj_buf(s, c, "wb1", use_dma)
            self._syncobj_commit(s, w.surf, so, tl_a, pa1, tl_r, pr1, b1, bw1, bh1)
            if rng.random() < 0.5:
                b2, bw2, bh2 = self._syncobj_buf(s, c, "wb2", False)
                self._syncobj_commit(s, w.surf, so, tl_a, pa2, tl_r, pr2, b2, bw2, bh2)
            s.rt(c)
            victim = rng.choice(["surface", "timeline", "syncobj_surface", "client"])
            if victim == "surface":
                s.req("%s.destroy" % w.tl)
                s.req("%s.destroy" % w.xs)
                s.req("%s.destroy" % w.surf)
                s.rt(c)
                if rng.random() < 0.35:
                    # Inert syncobj surface error (NO_SURFACE)
                    s.req("%s.set_acquire_point" % so, "o:" + tl_a, "u:0", "u:10")
                    s.rt(c)
                else:
                    s.req("%s.destroy" % so)
                    s.req("%s.destroy" % tl_a)
                    if not same:
                        s.req("%s.destroy" % tl_r)
                    s.req("%s.destroy" % mgr)
                    s.rt(c)
            elif victim == "timeline":
                s.req("%s.destroy" % tl_a)
                if not same:
                    s.req("%s.destroy" % tl_r)
                s.rt(c)
                s.req("%s.destroy" % w.tl)
                s.req("%s.destroy" % w.xs)
                s.req("%s.destroy" % w.surf)
                s.req("%s.destroy" % so)
                s.req("%s.destroy" % mgr)
                s.rt(c)
            elif victim == "syncobj_surface":
                s.req("%s.destroy" % so)
                s.rt(c)
                if rng.random() < 0.5:
                    s.add("syncobj_signal", tl_a, pa2)
                    s.rt(c)
                s.req("%s.destroy" % tl_a)
                if not same:
                    s.req("%s.destroy" % tl_r)
                s.req("%s.destroy" % mgr)
                s.rt(c)
            else:  # client
                s.add("disconnect", c)
            return

        # scenario == "edge" (protocol validation paths with real timelines)
        tl = s.n("tl")
        s.req("%s.import_timeline" % mgr, "new:" + tl, "h:syncobj:5")
        edge = rng.choice(["conflict", "no_buffer_acq", "no_buffer_rel",
                           "no_acq", "no_rel", "dup_surface"])
        if edge == "conflict":
            # Same timeline with acquire >= release -> CONFLICTING_POINTS
            b, bw, bh = self._syncobj_buf(s, c, "eb", use_dma)
            self._syncobj_commit(s, w.surf, so, tl, 5, tl, rng.choice([5, 3]), b, bw, bh)
        elif edge == "no_buffer_acq":
            s.req("%s.set_acquire_point" % so, "o:" + tl, "u:0", "u:1")
            s.req("%s.commit" % w.surf)
        elif edge == "no_buffer_rel":
            s.req("%s.set_release_point" % so, "o:" + tl, "u:0", "u:2")
            s.req("%s.commit" % w.surf)
        elif edge == "no_acq":
            b, bw, bh = self._syncobj_buf(s, c, "eb", False)
            s.req("%s.set_release_point" % so, "o:" + tl, "u:0", "u:2")
            s.req("%s.attach" % w.surf, "o:" + b, "i:0", "i:0")
            s.req("%s.commit" % w.surf)
        elif edge == "no_rel":
            b, bw, bh = self._syncobj_buf(s, c, "eb", False)
            s.req("%s.set_acquire_point" % so, "o:" + tl, "u:0", "u:1")
            s.req("%s.attach" % w.surf, "o:" + b, "i:0", "i:0")
            s.req("%s.commit" % w.surf)
        else:  # dup_surface -> SURFACE_EXISTS
            so_dup = s.n("so_dup")
            s.req("%s.get_surface" % mgr, "new:" + so_dup, "o:" + w.surf)
        s.rt(c)

    def _colorman(self, s, free, xfree):
        """wp_color_manager_v1: output and surface feedback image descriptions,
        parametric image description creation with realistic primaries,
        transfer functions and HDR mastering metadata, and surface commit."""
        rng = s.rng
        c = free[0]
        s.add("connect", c)
        cm_ver = min(2, self.gl.get("wp_color_manager_v1", 2))
        cm = s.bind(c, "cm", "wp_color_manager_v1", cm_ver)
        out = s.bind(c, "out", "wl_output", 4)
        w = self._window(s, c, "cw", full=False)
        # output image description + info
        cmo = s.n("cmo")
        odesc = s.n("odesc")
        oinfo = s.n("oinfo")
        s.req("%s.get_output" % cm, "new:" + cmo, "o:" + out)
        s.req("%s.get_image_description" % cmo, "new:" + odesc)
        s.rt(c)
        s.req("%s.get_information" % odesc, "new:" + oinfo)
        s.rt(c)
        # surface + surface feedback preferred image description
        cms = s.n("cms")
        cmf = s.n("cmf")
        pref = s.n("pref")
        pinfo = s.n("pinfo")
        s.req("%s.get_surface" % cm, "new:" + cms, "o:" + w.surf)
        s.req("%s.get_surface_feedback" % cm, "new:" + cmf, "o:" + w.surf)
        s.req("%s.%s" % (cmf, rng.choice(["get_preferred", "get_preferred_parametric"])),
              "new:" + pref)
        s.rt(c)
        s.req("%s.get_information" % pref, "new:" + pinfo)
        s.rt(c)
        # parametric image description(s) attached to the surface
        tfs = [1, 2, 5, 11] + ([14] if cm_ver >= 2 else [])
        prims = [1, 6]  # srgb, bt2020
        descs = []
        for i in range(rng.randint(1, 2)):
            cp = s.n("cp%d" % i)
            desc = s.n("desc%d" % i)
            s.req("%s.create_parametric_creator" % cm, "new:" + cp)
            s.req("%s.set_primaries_named" % cp, "u:%d" % rng.choice(prims))
            s.req("%s.set_tf_named" % cp, "u:%d" % rng.choice(tfs))
            if rng.random() < 0.5:
                mp = rng.choice(CM_MASTERING_PRIMARIES)
                s.req("%s.set_mastering_display_primaries" % cp,
                      *("i:%d" % v for v in mp))
            mlum = None
            if rng.random() < 0.5:
                mlum = rng.choice(CM_MASTERING_LUMINANCES)
                s.req("%s.set_mastering_luminance" % cp, "u:%d" % mlum[0], "u:%d" % mlum[1])
            if rng.random() < 0.5:
                hi = mlum[1] if mlum else 1000
                cll = rng.choice([v for v in (200, 400, 1000, 4000) if v <= hi] or [hi])
                fall = rng.choice([v for v in (80, 100, 200, 400) if v <= cll] or [cll])
                s.req("%s.set_max_cll" % cp, "u:%d" % cll)
                s.req("%s.set_max_fall" % cp, "u:%d" % fall)
            s.req("%s.create" % cp, "new:" + desc)
            descs.append(desc)
            s.rt(c)
            s.req("%s.set_image_description" % cms, "o:" + desc, "u:0")  # perceptual
            if i == 0:
                b = s.n("cb0")
                s.req("%s.create_buffer" % s.pools[c], "new:" + b, "i:0",
                      "i:%d" % FIRST[0], "i:%d" % FIRST[1], "i:%d" % STRIDE, "u:1")
                s.req("%s.attach" % w.surf, "o:" + b, "i:0", "i:0")
                s.req("%s.damage_buffer" % w.surf, "i:0", "i:0",
                      "i:%d" % FIRST[0], "i:%d" % FIRST[1])
            s.req("%s.commit" % w.surf)
            s.rt(c)
        if rng.random() < 0.5:
            s.req("%s.unset_image_description" % cms)
            s.req("%s.commit" % w.surf)
            s.rt(c)
        if rng.random() < 0.25:
            # destroy surface before color-management wrappers (inert path)
            s.req("%s.destroy" % w.tl)
            s.req("%s.destroy" % w.xs)
            s.req("%s.destroy" % w.surf)
            s.rt(c)
        for d in descs:
            s.req("%s.destroy" % d)
        for obj in (pref, odesc, cmf, cms, cmo, cm):
            s.req("%s.destroy" % obj)
        s.rt(c)

    def _shmfd(self, s, free, xfree):
        """Named shared-memory fds (`fd_shm` + `h:$NAME`) shrunk, grown,
        rewritten and closed after being sent for shm pools (before/after
        commit and screencopy), virtual keyboard keymaps, gamma tables and
        ICC profiles."""
        rng = s.rng
        c = free[0]
        s.add("connect", c)
        choices = [("pool", 5)]
        if all(g in self.gl for g in ("zwp_virtual_keyboard_manager_v1", "wl_seat")):
            choices.append(("keymap", 2))
        if all(g in self.gl for g in ("zwlr_gamma_control_manager_v1", "wl_output")):
            choices.append(("gamma", 2))
        if "wp_color_manager_v1" in self.gl:
            choices.append(("icc", 1))
        kind = rng.choices([k for k, _ in choices], weights=[w for _, w in choices], k=1)[0]

        if kind == "pool":
            comp = s.glob(c, "comp", "wl_compositor", 6)
            wm = s.glob(c, "wm", "xdg_wm_base", 5)
            shm = s.glob(c, "shm", "wl_shm", 2)
            mfd = s.n("mfd")
            pool = s.n("mpool")
            buf = s.n("mbuf")
            sub = rng.choice(
                ["shrink_before", "shrink_after", "grow_resize", "rewrite_shrink"]
                + (["screencopy_shrunk"] if all(g in self.gl for g in ("zwlr_screencopy_manager_v1", "wl_output")) else []))
            if sub == "screencopy_shrunk":
                out = s.bind(c, "out", "wl_output", 4)
                scm = s.bind(c, "scm", "zwlr_screencopy_manager_v1",
                             min(3, self.gl["zwlr_screencopy_manager_v1"]))
                fr = s.n("fr")
                s.req("%s.capture_output" % scm, "new:" + fr, "i:1", "o:" + out)
                s.rt(c)
                s.add("fd_shm", mfd, "4096000", "00")
                s.req("%s.create_pool" % shm, "new:" + pool, "h:$" + mfd, "i:4096000")
                s.req("%s.create_buffer" % pool, "new:" + buf, "i:0",
                      "i:$ev!:%s.buffer.1" % fr, "i:$ev:%s.buffer.2" % fr,
                      "i:$ev:%s.buffer.3" % fr, "u:$ev:%s.buffer.0" % fr)
                s.add("fd_trunc", mfd, str(rng.choice([0, 4096])))
                s.req("%s.copy" % fr, "o:" + buf)
                s.wait(30)
                s.rt(c)
                s.add("fd_close", mfd)
                return

            surf, xs, tl = s.n("surf"), s.n("xs"), s.n("tl")
            init_sz = 4096 if sub == "grow_resize" else 65536
            s.add("fd_shm", mfd, str(init_sz), "80")
            s.req("%s.create_pool" % shm, "new:" + pool, "h:$" + mfd, "i:%d" % init_sz)
            s.req("%s.create_surface" % comp, "new:" + surf)
            s.req("%s.get_xdg_surface" % wm, "new:" + xs, "o:" + surf)
            s.req("%s.get_toplevel" % xs, "new:" + tl)
            s.req("%s.commit" % surf)
            s.rt(c)
            s.req("%s.ack_configure" % xs, "u:$ev!:%s.configure.0" % xs)
            if sub == "grow_resize":
                if rng.random() < 0.65:
                    s.add("fd_grow", mfd, "65536", "44")
                s.req("%s.resize" % pool, "i:65536")
                s.req("%s.create_buffer" % pool, "new:" + buf, "i:0", "i:128", "i:128", "i:512", "u:1")
                s.req("%s.attach" % surf, "o:" + buf, "i:0", "i:0")
                s.req("%s.damage_buffer" % surf, "i:0", "i:0", "i:128", "i:128")
                s.req("%s.commit" % surf)
                s.wait(25)
                s.rt(c)
                s.add("fd_trunc", mfd, "4096")
                s.req("%s.damage_buffer" % surf, "i:0", "i:0", "i:128", "i:128")
                s.req("%s.commit" % surf)
                s.wait(25)
                s.rt(c)
            elif sub == "shrink_before":
                s.req("%s.create_buffer" % pool, "new:" + buf, "i:0", "i:128", "i:128", "i:512", "u:1")
                s.add("fd_trunc", mfd, str(rng.choice([0, 1, 4096, 16384])))
                s.req("%s.attach" % surf, "o:" + buf, "i:0", "i:0")
                s.req("%s.damage_buffer" % surf, "i:0", "i:0", "i:128", "i:128")
                s.req("%s.commit" % surf)
                s.wait(25)
                s.rt(c)
            elif sub == "shrink_after":
                s.req("%s.create_buffer" % pool, "new:" + buf, "i:0", "i:128", "i:128", "i:512", "u:1")
                s.req("%s.attach" % surf, "o:" + buf, "i:0", "i:0")
                s.req("%s.damage_buffer" % surf, "i:0", "i:0", "i:128", "i:128")
                s.req("%s.commit" % surf)
                s.add("fd_trunc", mfd, str(rng.choice([0, 4096])))
                s.wait(25)
                s.rt(c)
                s.req("%s.damage_buffer" % surf, "i:0", "i:0", "i:128", "i:128")
                s.req("%s.commit" % surf)
                s.wait(25)
                s.rt(c)
            else:
                s.req("%s.create_buffer" % pool, "new:" + buf, "i:0", "i:128", "i:128", "i:512", "u:1")
                s.req("%s.attach" % surf, "o:" + buf, "i:0", "i:0")
                s.req("%s.damage_buffer" % surf, "i:0", "i:0", "i:128", "i:128")
                s.req("%s.commit" % surf)
                s.add("fd_write", mfd, "0", "4096", rng.choice(["44", "cc", "ff"]))
                s.add("fd_write", mfd, "0", "a:ff00ff00")
                s.wait(20)
                s.add("fd_trunc", mfd, "0")
                s.req("%s.damage_buffer" % surf, "i:0", "i:0", "i:128", "i:128")
                s.req("%s.commit" % surf)
                s.wait(25)
                s.rt(c)
            if rng.random() < 0.75:
                s.add("fd_close", mfd)
            return

        if kind == "keymap":
            seat = s.glob(c, "seat", "wl_seat", 9)
            vkm = s.glob(c, "vkm", "zwp_virtual_keyboard_manager_v1", 1)
            vk = s.n("vk")
            kfd = s.n("kfd")
            s.req("%s.create_virtual_keyboard" % vkm, "o:" + seat, "new:" + vk)
            s.add("fd_shm", kfd, "keymap")
            s.req("%s.keymap" % vk, "u:1", "h:$" + kfd, "u:$keymap_size")
            s.rt(c)
            sub = rng.choice(["shrink", "rewrite", "grow"])
            if sub == "shrink":
                s.add("fd_trunc", kfd, str(rng.choice([0, 16, 256])))
                s.req("%s.keymap" % vk, "u:1", "h:$" + kfd, "u:$keymap_size")
            elif sub == "rewrite":
                s.add("fd_write", kfd, "0", "64", "41")
                s.req("%s.keymap" % vk, "u:1", "h:$" + kfd, "u:$keymap_size")
            else:
                s.add("fd_grow", kfd, "131072", "00")
                s.req("%s.keymap" % vk, "u:1", "h:$" + kfd, "u:131072")
            s.rt(c)
            s.add("fd_close", kfd)
            return

        if kind == "gamma":
            out = s.bind(c, "out", "wl_output", 4)
            gcm = s.bind(c, "gcm", "zwlr_gamma_control_manager_v1", 1)
            gc = s.n("gc")
            gfd = s.n("gfd")
            s.req("%s.get_gamma_control" % gcm, "new:" + gc, "o:" + out)
            s.rt(c)
            s.add("fd_shm", gfd, "3072", "80")
            sub = rng.choice(["shrink_before", "grow_before", "valid_rewrite_shrink"])
            if sub == "shrink_before":
                s.add("fd_trunc", gfd, str(rng.choice([0, 100, 3070])))
                s.req("%s.set_gamma" % gc, "h:$" + gfd)
            elif sub == "grow_before":
                s.add("fd_grow", gfd, "6144", "40")
                s.req("%s.set_gamma" % gc, "h:$" + gfd)
            else:
                s.req("%s.set_gamma" % gc, "h:$" + gfd)
                s.rt(c)
                s.add("fd_write", gfd, "0", "3072", "40")
                s.req("%s.set_gamma" % gc, "h:$" + gfd)
                s.add("fd_trunc", gfd, "0")
            s.rt(c)
            s.add("fd_close", gfd)
            return

        # icc
        cm = s.bind(c, "cm", "wp_color_manager_v1", min(2, self.gl["wp_color_manager_v1"]))
        ic = s.n("ic")
        desc = s.n("idesc")
        ifd = s.n("ifd")
        s.add("fd_shm", ifd, "4096", "00")
        s.add("fd_write", ifd, "0", "a:00001000")
        s.add("fd_write", ifd, "36", "a:61637370")
        s.req("%s.create_icc_creator" % cm, "new:" + ic)
        s.req("%s.set_icc_file" % ic, "h:$" + ifd, "u:0", "u:4096")
        sub = rng.choice(["shrink_before", "shrink_after", "grow_rewrite"])
        if sub == "shrink_before":
            s.add("fd_trunc", ifd, str(rng.choice([0, 64])))
            s.req("%s.create" % ic, "new:" + desc)
        elif sub == "shrink_after":
            s.req("%s.create" % ic, "new:" + desc)
            s.add("fd_trunc", ifd, "0")
        else:
            s.add("fd_grow", ifd, "8192", "00")
            s.add("fd_write", ifd, "0", "64", "ff")
            s.req("%s.create" % ic, "new:" + desc)
        s.rt(c)
        s.add("fd_close", ifd)

"""Client buffers that wl_shm accepts but the renderer can't upload, for the
mutator (fuzz.py --upload-fail-weight).

wl_shm accepts any stride of at least width * bytes per pixel for an
advertised format. The pixman renderer (wlroots' default on the headless
backend) needs rows that are a whole number of 32-bit words:
pixman_image_create_bits rejects the rest, and wlroots logs "Failed to
upload buffer". The surface keeps its committed state (buffer size,
viewport, a mapped role) with no texture behind it. An ordinary client
gets there with a 16-bit format (RGB565 or BGR565, which pixman and GLES2
both advertise) at an odd width and a tight stride, e.g. 101x51 with a
stride of 202 bytes. That is the only kind of failing buffer generated
here: misaligned strides of 32-bit formats would fail the same way, but no
real client sends them.

A snippet alternates such buffers with good ones on one surface. The
surface is the role surface itself or a subsurface of it, with or without
a viewport, and the role is a toplevel, a popup, a layer surface, a cursor
or an input-method popup. A failing buffer can come first (the role maps
with no texture), after a good one, or with a size and viewport change in
the same commit (swaywm/sway#9176, there with oversized buffers on
Vulkan). The other mode acts on a wl_surface the program already has,
whatever its role.

    g = UploadFailGen(weight=4, globals=model.globals)
    g.mutate(prog, rng, mutator)          # one insertion, in place
    g.snippet(rng, st, prefix) -> [Line]  # a coherent sequence
"""
from __future__ import annotations

from wlfz import Line, names_defined

CLIENTS = ["c0", "c1", "c2", "c3"]

ARGB8888, XRGB8888 = 0, 1
RGB565, BGR565 = 0x36314752, 0x36314742

# Sizes a client draws at. A failing 16-bit buffer has an odd width;
# good ones are 32-bit (any width) or 16-bit with an even width.
GOOD_W = [64, 100, 128, 200, 256, 320]
BAD_W = [17, 33, 63, 101, 127, 199, 241, 319]
HEIGHTS = [24, 30, 48, 64, 100, 150, 200, 240]
CURSOR_GOOD = [24, 32, 48]
CURSOR_BAD = [23, 25, 31, 47]
DEST = [(64, 64), (100, 30), (200, 150), (300, 40), (640, 400), (1280, 30)]
CURSOR_DEST = [(24, 24), (32, 32), (48, 48), (64, 64)]

ROLES = ["toplevel", "popup", "layer", "cursor", "im_popup"]
ROLE_GLOBALS = {
    "toplevel": ["xdg_wm_base"],
    "popup": ["xdg_wm_base"],
    "layer": ["zwlr_layer_shell_v1"],
    # a seat has no pointer until a pointer device exists; on a headless
    # compositor the virtual pointer is it
    "cursor": ["xdg_wm_base", "wl_seat", "zwlr_virtual_pointer_manager_v1"],
    "im_popup": ["xdg_wm_base", "wl_seat", "zwp_input_method_manager_v2",
                 "zwp_text_input_manager_v3"],
}
BASE_GLOBALS = ["wl_compositor", "wl_shm"]


def _plain_surfaces(lines):
    """Surfaces whose last attach was a buffer (so their role, if any, is
    configured) and that have no viewport or buffer scale: a smaller or
    odd-width buffer can't make those a protocol error."""
    out, skip = set(), set()
    for l in lines:
        f = l.fields
        if l.kind != "req" or len(f) < 2:
            continue
        host, _, meth = f[0].partition(".")
        if meth == "attach":
            (out.discard if f[1] == "o:null" else out.add)(host)
        elif meth == "set_buffer_scale":
            skip.add(host)
        elif meth == "get_viewport" and len(f) > 2:
            skip.add(f[2][2:])
    return out - skip


class Buf:
    def __init__(self, name, off, w, h, stride, fmt, good):
        self.name, self.off, self.w, self.h = name, off, w, h
        self.stride, self.fmt, self.good = stride, fmt, good

    @property
    def size(self):
        return self.stride * self.h


def _prefix(prog):
    """uN_ such that no name in prog starts with it."""
    used = set()
    for l in prog.lines:
        for nm in names_defined(l):
            if nm.startswith("u") and "_" in nm:
                used.add(nm.split("_", 1)[0])
    i = 0
    while "u%d" % i in used:
        i += 1
    return "u%d_" % i


class _Snip:
    """Lines of one snippet, with names under one prefix."""

    def __init__(self, rng, gl, client, prefix):
        self.rng, self.gl, self.c, self.p = rng, gl, client, prefix
        self.lines = []
        self.ncb = 0

    def n(self, base):
        return self.p + base

    def add(self, kind, *fields):
        self.lines.append(Line(kind, [str(f) for f in fields]))

    def req(self, *fields):
        self.add("req", *fields)

    def bind(self, base, iface, want):
        self.add("bind", self.c, self.n(base), iface, min(want, self.gl[iface]))
        return self.n(base)

    def roundtrip(self):
        self.add("roundtrip", self.c)


class UploadFailGen:
    def __init__(self, weight=4, globals=None):
        self.weight = weight
        self.gl = dict(globals or {})

    def roles(self):
        if not all(g in self.gl for g in BASE_GLOBALS):
            return []
        return [r for r in ROLES if all(g in self.gl for g in ROLE_GLOBALS[r])]

    # -- entry point ----------------------------------------------------------

    def mutate(self, prog, rng, mut):
        """Insert one snippet at a random op boundary of prog. A third of the
        time, alternate buffers on a wl_surface the program already has."""
        if not self.roles():
            return
        at, st = mut._pick_insert(prog)
        prefix = _prefix(prog)
        surfs = [o for o in st.live_objs(iface="wl_surface")
                 if o.client in st.clients and o.name in _plain_surfaces(prog.lines[:at])]
        if surfs and rng.random() < 0.33:
            lines = self.on_surface(rng, rng.choice(surfs), prefix)
        else:
            taken = {l.fields[0] for l in prog.lines if l.kind == "connect" and l.fields}
            lines = self.snippet(rng, st, prefix, taken)
        prog.lines[at:at] = lines

    # -- buffers --------------------------------------------------------------

    def _buffers(self, s, cursor=False):
        """A pool with two good and two failing buffers (and sometimes a good
        16-bit one), at page-aligned offsets as a client lays them out."""
        rng = s.rng
        gw = CURSOR_GOOD if cursor else GOOD_W
        bw = CURSOR_BAD if cursor else BAD_W
        hs = CURSOR_GOOD if cursor else HEIGHTS
        specs = []
        g = rng.sample(gw, 2)
        for i in range(2):
            w, h = g[i], rng.choice(hs)
            specs.append(("g%d" % i, w, h, w * 4, rng.choice([ARGB8888, XRGB8888]), True))
        b = rng.sample(bw, 2)
        for i in range(2):
            w, h = b[i], rng.choice(hs)
            specs.append(("b%d" % i, w, h, w * 2, rng.choice([RGB565, BGR565]), False))
        if rng.random() < 0.3:
            w = rng.choice(gw)
            specs.append(("g565", w, rng.choice(hs), w * 2, rng.choice([RGB565, BGR565]), True))
        bufs, off = [], 0
        for name, w, h, stride, fmt, good in specs:
            buf = Buf(s.n(name), off, w, h, stride, fmt, good)
            bufs.append(buf)
            off += (buf.size + 4095) & ~4095
        shm = s.bind("shm", "wl_shm", 2)
        pool = s.n("pool")
        s.req("%s.create_pool" % shm, "new:" + pool, "h:shm:%d:80" % off, "i:%d" % off)
        for b in bufs:
            s.req("%s.create_buffer" % pool, "new:" + b.name, "i:%d" % b.off,
                  "i:%d" % b.w, "i:%d" % b.h, "i:%d" % b.stride, "u:%d" % b.fmt)
        return bufs

    def _sequence(self, rng, bufs):
        """The buffers to commit in turn: at least one failing and one good,
        sometimes the 9176 order (big fails, small works, big fails)."""
        good = [b for b in bufs if b.good]
        bad = [b for b in bufs if not b.good]
        if rng.random() < 0.3:
            big = max(bad, key=lambda b: b.w * b.h)
            small = min(good, key=lambda b: (b.w * b.h >= big.w * big.h, b.w * b.h))
            return [big, small, big] + ([small] if rng.random() < 0.5 else [])
        n = rng.randint(2, 6)
        seq = [rng.choice(bufs) for _ in range(n)]
        if not any(not b.good for b in seq):
            seq[rng.randrange(n)] = rng.choice(bad)
        if not any(b.good for b in seq):
            seq[rng.randrange(n)] = rng.choice(good)
        return seq

    # -- roles ----------------------------------------------------------------

    def _toplevel(self, s, comp, wm, base, first=None):
        """An xdg toplevel, configured; mapped with `first` if given."""
        surf, xs, tl = s.n(base), s.n(base + "_xs"), s.n(base + "_tl")
        s.req("%s.create_surface" % comp, "new:" + surf)
        s.req("%s.get_xdg_surface" % wm, "new:" + xs, "o:" + surf)
        s.req("%s.get_toplevel" % xs, "new:" + tl)
        s.req("%s.set_title" % tl, 's:"wlfz upload"')
        s.req("%s.commit" % surf)
        s.roundtrip()
        s.req("%s.ack_configure" % xs, "u:$ev!:%s.configure.0" % xs)
        if first is not None:
            self._attach(s, surf, first)
            s.req("%s.commit" % surf)
            s.roundtrip()
            # ack the configure that mapping sends (the tiled size), as a
            # client does; until then sway's transaction keeps the window
            # out of the scene, so the pointer can't enter it
            s.req("%s.ack_configure" % xs, "u:$ev!:%s.configure.0" % xs)
            s.req("%s.commit" % surf)
            s.roundtrip()
        return surf, xs

    def _attach(self, s, surf, buf, damage_buffer=True):
        s.req("%s.attach" % surf, "o:" + buf.name, "i:0", "i:0")
        s.req("%s.%s" % (surf, "damage_buffer" if damage_buffer else "damage"),
              "i:0", "i:0", "i:%d" % buf.w, "i:%d" % buf.h)

    def snippet(self, rng, st, prefix, taken=()):
        """`taken`: clients the program connects anywhere, not to reuse."""
        roles = self.roles()
        if not roles:
            return []
        free = [c for c in CLIENTS if c not in st.clients and c not in taken]
        usable = st.usable_clients()
        if free and (not usable or rng.random() < 0.5):
            client, new = free[0], True
        elif usable:
            client, new = rng.choice(usable), False
        else:
            return []
        s = _Snip(rng, self.gl, client, prefix)
        if new:
            s.add("connect", client)
        role = rng.choice(roles)
        comp = s.bind("comp", "wl_compositor", 6)
        bufs = self._buffers(s, cursor=(role == "cursor"))
        good0 = next(b for b in bufs if b.good)
        sub = ("wl_subcompositor" in self.gl and
               rng.random() < (0.15 if role == "cursor" else 0.35))
        # the role surface; it gets a good buffer up front when a subsurface
        # carries the alternation, else its first buffer is the sequence's
        acks = []          # (xdg_surface or layer surface) to ack after commits
        moves = None       # virtual pointer, for the cursor role
        recursor = None    # (pointer, surface, hx, hy) to set the cursor again
        unmap_ok = False   # a null attach is valid on this role
        wm = s.bind("wm", "xdg_wm_base", 5) if "xdg_wm_base" in ROLE_GLOBALS[role] else None
        first = good0 if sub else None
        if role == "toplevel":
            surf, xs = self._toplevel(s, comp, wm, "surf", first)
            acks.append(xs)
        elif role == "popup":
            _, pxs = self._toplevel(s, comp, wm, "par", good0)
            pos, surf, xs = s.n("pos"), s.n("surf"), s.n("surf_xs")
            s.req("%s.create_positioner" % wm, "new:" + pos)
            s.req("%s.set_size" % pos, "i:%d" % good0.w, "i:%d" % good0.h)
            s.req("%s.set_anchor_rect" % pos, "i:0", "i:0", "i:10", "i:10")
            s.req("%s.set_anchor" % pos, "u:%d" % rng.choice([0, 4, 8]))
            s.req("%s.set_constraint_adjustment" % pos, "u:%d" % rng.choice([0, 15, 63]))
            s.req("%s.create_surface" % comp, "new:" + surf)
            s.req("%s.get_xdg_surface" % wm, "new:" + xs, "o:" + surf)
            s.req("%s.get_popup" % xs, "new:" + s.n("popup"), "o:" + pxs, "o:" + pos)
            s.req("%s.commit" % surf)
            s.roundtrip()
            s.req("%s.ack_configure" % xs, "u:$ev!:%s.configure.0" % xs)
            if first is not None:
                self._attach(s, surf, first)
                s.req("%s.commit" % surf)
                s.roundtrip()
            acks.append(xs)
        elif role == "layer":
            shell = s.bind("ls", "zwlr_layer_shell_v1", 5)
            surf, lsurf = s.n("surf"), s.n("lsurf")
            s.req("%s.create_surface" % comp, "new:" + surf)
            s.req("%s.get_layer_surface" % shell, "new:" + lsurf, "o:" + surf, "o:null",
                  "u:%d" % rng.choice([0, 1, 2, 3]), 's:"wlfz"')
            s.req("%s.set_size" % lsurf, "u:%d" % good0.w, "u:%d" % good0.h)
            s.req("%s.set_anchor" % lsurf, "u:%d" % rng.choice([0, 1, 13, 2, 14, 15]))
            if rng.random() < 0.5:
                s.req("%s.set_exclusive_zone" % lsurf, "i:%d" % good0.h)
            s.req("%s.commit" % surf)
            s.roundtrip()
            s.req("%s.ack_configure" % lsurf, "u:$ev!:%s.configure.0" % lsurf)
            if first is not None:
                self._attach(s, surf, first)
                s.req("%s.commit" % surf)
                s.roundtrip()
            acks.append(lsurf)
        elif role == "cursor":
            seat = s.bind("seat", "wl_seat", 9)
            vpm = s.bind("vpm", "zwlr_virtual_pointer_manager_v1", 2)
            moves = s.n("vptr")
            s.req("%s.create_virtual_pointer" % vpm, "o:" + seat, "new:" + moves)
            s.roundtrip()
            ptr = s.n("ptr")
            s.req("%s.get_pointer" % seat, "new:" + ptr)
            # the window under the pointer: a toplevel with a good buffer of
            # its own pool (the cursor buffers are cursor sized)
            shm = s.n("shm")
            w, h = rng.choice([(400, 300), (640, 480)])
            pbuf = Buf(s.n("winbuf"), 0, w, h, w * 4, XRGB8888, True)
            s.req("%s.create_pool" % shm, "new:" + s.n("winpool"),
                  "h:shm:%d:80" % pbuf.size, "i:%d" % pbuf.size)
            s.req("%s.create_buffer" % s.n("winpool"), "new:" + pbuf.name, "i:0",
                  "i:%d" % w, "i:%d" % h, "i:%d" % pbuf.stride, "u:%d" % XRGB8888)
            self._toplevel(s, comp, wm, "win", pbuf)
            s.req("%s.motion_absolute" % moves, "u:0", "u:%d" % rng.choice([320, 640, 960]),
                  "u:%d" % rng.choice([200, 400, 600]), "u:1280", "u:800")
            s.req("%s.frame" % moves)
            s.roundtrip()
            surf = s.n("cur")
            s.req("%s.create_surface" % comp, "new:" + surf)
            hx, hy = rng.choice([(0, 0), (1, 1), (good0.w // 2, good0.h // 2)])
            s.req("%s.set_cursor" % ptr, "u:$ev:%s.enter.0" % ptr, "o:" + surf,
                  "i:%d" % hx, "i:%d" % hy)
            recursor = (ptr, surf, hx, hy)
            unmap_ok = True
            if first is not None:
                self._attach(s, surf, first)
                s.req("%s.commit" % surf)
                s.roundtrip()
        else:  # im_popup
            seat = s.bind("seat", "wl_seat", 9)
            imm = s.bind("imm", "zwp_input_method_manager_v2", 1)
            tim = s.bind("tim", "zwp_text_input_manager_v3", 1)
            im, ti = s.n("im"), s.n("ti")
            s.req("%s.get_input_method" % imm, "o:" + seat, "new:" + im)
            s.req("%s.get_text_input" % tim, "new:" + ti, "o:" + seat)
            self._toplevel(s, comp, wm, "win", good0)
            s.req("%s.enable" % ti)
            s.req("%s.set_cursor_rectangle" % ti, "i:20", "i:30", "i:2", "i:16")
            s.req("%s.commit" % ti)
            s.roundtrip()
            surf = s.n("ims")
            s.req("%s.create_surface" % comp, "new:" + surf)
            s.req("%s.get_input_popup_surface" % im, "new:" + s.n("imp"), "o:" + surf)
            unmap_ok = True
            if first is not None:
                self._attach(s, surf, first)
                s.req("%s.commit" % surf)
                s.roundtrip()
        parent = None
        if sub:
            subc = s.bind("subc", "wl_subcompositor", 1)
            parent, surf = surf, s.n("child")
            s.req("%s.create_surface" % comp, "new:" + surf)
            ss = s.n("sub")
            s.req("%s.get_subsurface" % subc, "new:" + ss, "o:" + surf, "o:" + parent)
            s.req("%s.set_position" % ss, "i:%d" % rng.choice([0, 10, -5, 40]),
                  "i:%d" % rng.choice([0, 10, -5, 30]))
            if rng.random() < 0.5:
                s.req("%s.set_desync" % ss)
            unmap_ok = True
        self._alternate(s, surf, self._sequence(rng, bufs), parent=parent,
                        acks=acks, moves=moves, recursor=recursor, unmap_ok=unmap_ok,
                        viewport=rng.random() < 0.5,
                        dest=CURSOR_DEST if role == "cursor" else DEST)
        return s.lines

    def on_surface(self, rng, obj, prefix):
        """Alternate buffers on a wl_surface the program already made."""
        s = _Snip(rng, self.gl, obj.client, prefix)
        bufs = self._buffers(s)
        self._alternate(s, obj.name, self._sequence(rng, bufs),
                        damage_buffer=obj.version >= 4)
        return s.lines

    # -- the alternation ------------------------------------------------------

    def _viewport_ops(self, s, vp, buf, src, dest):
        """Viewport changes for a commit of `buf`; returns the new source.
        A source that no longer fits the buffer is always replaced."""
        rng = s.rng
        fits = src is None or (src[0] + src[2] <= buf.w and src[1] + src[3] <= buf.h)
        r = rng.random()
        if not fits or r < 0.4:
            if rng.random() < 0.15:
                s.req("%s.set_source" % vp, "f:-1", "f:-1", "f:-1", "f:-1")
                src = None
            else:
                if rng.random() < 0.6:
                    src = (0, 0, buf.w, buf.h)
                else:
                    src = (buf.w // 4, buf.h // 4, max(1, buf.w // 2), max(1, buf.h // 2))
                s.req("%s.set_source" % vp, *("f:%d" % v for v in src))
        if rng.random() < 0.4:
            if rng.random() < 0.15:
                s.req("%s.set_destination" % vp, "i:-1", "i:-1")
            else:
                d = rng.choice(dest + [(buf.w * 2, buf.h * 2)])
                s.req("%s.set_destination" % vp, "i:%d" % d[0], "i:%d" % d[1])
        return src

    def _alternate(self, s, surf, seq, parent=None, acks=(), moves=None,
                   recursor=None, unmap_ok=False, viewport=False, dest=DEST,
                   damage_buffer=True):
        rng = s.rng
        vp, src, cur = None, None, None
        if viewport and "wp_viewporter" in self.gl:
            vpr = s.bind("vpr", "wp_viewporter", 1)
            vp = s.n("vp")
            s.req("%s.get_viewport" % vpr, "new:" + vp, "o:" + surf)
        for buf in seq:
            if unmap_ok and cur is not None and rng.random() < 0.1:
                # unmap, as a client hiding a popup or cursor does
                s.req("%s.attach" % surf, "o:null", "i:0", "i:0")
                s.req("%s.commit" % surf)
                if parent:
                    s.req("%s.commit" % parent)
                s.roundtrip()
                cur = None
                if vp and src is not None:
                    s.req("%s.set_source" % vp, "f:-1", "f:-1", "f:-1", "f:-1")
                    src = None
            self._attach(s, surf, buf, damage_buffer)
            cur = buf
            if vp:
                src = self._viewport_ops(s, vp, buf, src, dest)
            if rng.random() < 0.3:
                s.ncb += 1
                s.req("%s.frame" % surf, "new:" + s.n("cb%d" % s.ncb))
            s.req("%s.commit" % surf)
            if parent:
                s.req("%s.commit" % parent)
            if rng.random() < 0.8:
                s.roundtrip()
            if rng.random() < 0.2:
                s.add("wait", 17)
            if vp and rng.random() < 0.15:
                # a viewport-only commit on whatever the buffer turned into
                src = self._viewport_ops(s, vp, cur, src, dest)
                s.req("%s.commit" % surf)
                if parent:
                    s.req("%s.commit" % parent)
                s.roundtrip()
            for a in acks:
                if rng.random() < 0.4:
                    s.req("%s.ack_configure" % a, "u:$ev!:%s.configure.0" % a)
            if moves and rng.random() < 0.4:
                s.req("%s.motion" % moves, "u:0", "f:%d" % rng.choice([1, 3, -2, 10]),
                      "f:%d" % rng.choice([1, 2, -1, 5]))
                s.req("%s.frame" % moves)
            if recursor and rng.random() < 0.15:
                ptr, csurf, hx, hy = recursor
                s.req("%s.set_cursor" % ptr, "u:$ev:%s.enter.0" % ptr, "o:" + csurf,
                      "i:%d" % hx, "i:%d" % hy)
        s.roundtrip()

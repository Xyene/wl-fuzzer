"""X11 client behaviour for the mutator: `x11` ops (client/src/x11.c).

Used when the target runs an X server that a window manager inside the
compositor manages (sway with Xwayland). Generates what a real, possibly
buggy or hostile, X client sends to that window manager: windows of every
kind and their lifecycles, the ICCCM/EWMH properties wlroots' XWM reads,
EWMH client messages, configure requests, focus and selections.

With input=True (fuzz.py --x11-input) it also does what X clients do with
input: event masks with key and pointer events, SetInputFocus with each
revert mode, keyboard and pointer grabs (also on the root, as dmenu does),
pointer warps, and override-redirect windows without a window type that
take the focus and grab the keyboard. With input=False it draws exactly
the random numbers it drew before input existed, so existing seeds and
campaigns generate the same programs.

With kill=True (fuzz.py --x11-kill), now and then (KILL_P of its
mutations) X toplevels are mapped and then the X server dies
(`killserver`: SIGSEGV or SIGKILL, standing in for an Xwayland crash;
the compositor restarts Xwayland) or an X client kills the window manager
(`killwm`: XKillClient; Xwayland exits once its clients are gone). The
program usually goes on with a new X client. Also now and then
(KILLCLIENT_P) an X client is killed (`killclient`: XKillClient on one
of its windows, by xkill on a connection of its own, by another client,
or by itself) and is usually started again. With kill=False it draws
what it drew before.

With structure=True (fuzz.py --x11-struct), STRUCT_P of its mutations
add a window-structure sequence of a real client: WM_NORMAL_HINTS (min,
max, base and increment sizes) then ConfigureRequests in and out of
them; configure storms before map and around unmap/map; override-redirect
changes (ChangeWindowAttributes) followed by a remap, a configure or
both; a client's managed window adopted into another client's window
(tabbed, a Qt container: `reparent ... by=X save`) and released, or the
embedder dying with it in its save-set; a window created inside another
client's window (xterm -into, mpv --wid) and detached; an XEmbed tray
(a `_NET_SYSTEM_TRAY_S0` owner, MANAGER, a dock request, the icon
reparented, EMBEDDED_NOTIFY) and the tray or icon going away. With
structure=False it draws what it drew before.

Values are those an X client can put on the wire: sizes and positions stay
within X11's CARD16/INT16, and the generator prefers ordinary values (a
640x480 window, min size 200x100) over edge ones (0, 65535, min > max).

    g = X11Gen(weight=6, input=False, kill=False, structure=False)
    g.mutate(prog, rng)           # one change to a Program, in place
    g.snippet(rng, st) -> [Line]  # a coherent sequence
"""
from __future__ import annotations

import re

from wlfz import Line, quote

CONNS = ["x0", "x1"]
MAX_WINDOWS = 24
# kill=True: share of mutations that kill the X server or its WM, and
# the most kill ops a program gets this way (the client skips a kill of
# an Xwayland too young for wlroots to restart, so more would not run)
KILL_P = 0.04
MAX_KILLS = 2
KILL_OPS = ("killserver", "killwm")
# kill=True: share of mutations that XKillClient one of the program's X
# clients, and the most such kills a program gets this way
KILLCLIENT_P = 0.04
MAX_KILLCLIENTS = 2
# xkill's connection
XKILL_CONNS = ["x3", "x2"]
# structure=True: share of mutations that add a window-structure
# sequence, and the waits (ms) a program may have before the sequences
# use round trips only (a program has 5 s)
STRUCT_P = 0.2
STRUCT_WAIT_MS = 1000

WINDOW_TYPES = ["NORMAL", "DIALOG", "UTILITY", "TOOLBAR", "SPLASH", "MENU",
                "DROPDOWN_MENU", "POPUP_MENU", "TOOLTIP", "NOTIFICATION", "COMBO",
                "DND", "DESKTOP", "DOCK"]
STATES = ["MODAL", "STICKY", "MAXIMIZED_VERT", "MAXIMIZED_HORZ", "SHADED",
          "SKIP_TASKBAR", "SKIP_PAGER", "HIDDEN", "FULLSCREEN", "ABOVE", "BELOW",
          "DEMANDS_ATTENTION", "FOCUSED"]
PROTOCOLS = ["WM_DELETE_WINDOW", "WM_TAKE_FOCUS", "_NET_WM_PING",
             "_NET_WM_SYNC_REQUEST"]
TITLES = ["xterm", "wlfz", "", "Save As…", "日本語 title",
          "a" * 300, "tab\there", b"\xff\xfe invalid utf-8 \xc3", "x" * 4000, "nul\x00inside"]
SIZES = [1, 10, 100, 200, 300, 400, 480, 600, 640, 800, 1024, 1280, 1920, 2560, 3840]
EDGE_SIZES = [0, 1, 32767, 65535]
POS = [0, 10, 100, 300, -50, 1000, 1279, -32768, 32767]
SELECTIONS = ["CLIPBOARD", "PRIMARY", "XdndSelection"]
TARGETS = ["UTF8_STRING", "TEXT", "STRING", "TARGETS", "text/plain", "text/uri-list",
           "INCR", "MULTIPLE", "TIMESTAMP"]

# event masks real clients select: a menu, a toolkit window, a game
EV_MASKS = ["key,focus", "key,button,focus,structure,property",
            "key,button,motion,enter,focus,structure,property,exposure",
            "button,motion,enter,structure", "structure,property,focus"]
PTR_MASKS = ["button", "button,motion", "button,motion,enter"]
WARP = [0, 1, 10, 100, 199, 300]
CURSOR_GLYPHS = [0, 24, 34, 52, 58, 60, 68, 70, 108, 116, 132, 150, 152]
DND_ACTIONS = ["copy", "move", "ask", "private", "none"]
SHAPE_RECTS = ["0,0,160,120", "20,20,200,150", "50,50,100,100",
               "0,0,320,240", "180,10,120,80", "10,10,40,40"]
STARTUP_MSGS = [
    "remove: ID=wlfz-launch-0001_TIME12345",
    'remove: ID="wlfz-app-0042_TIME0" SCREEN=0',
    "remove: ID=wlfz-short_TIME0",
    "new: ID=wlfz-launch-0002_TIME99 NAME=wlfz SCREEN=0",
    "change: ID=wlfz-launch-0002_TIME99 NAME=xterm",
]

_CONNECT_RE = re.compile(r"^x[0-3]$")


def sval(v):
    """An s:"..." token: str is written as UTF-8 text, bytes byte by byte
    (so invalid UTF-8 can be expressed)."""
    if isinstance(v, bytes):
        return 's:"%s"' % "".join(
            chr(b) if 0x20 <= b < 0x7f and b not in b'"\\' else "\\x%02x" % b for b in v)
    return "s:" + quote(v)


def _size(rng):
    return rng.choice(EDGE_SIZES) if rng.random() < 0.08 else rng.choice(SIZES)


def _pos(rng):
    return rng.choice(POS)


class XState:
    """X names a program has created up to some line.

    With track=True (structure=True) it also follows what the X server
    does to windows: reparenting (a reparented window is a toplevel only
    under the root), a destroyed window's descendants, a closed
    connection's windows, and its save-set (windows of other clients
    inside its windows go back to the root). track=False keeps what
    it computed before, which the generator's draws depend on."""

    def __init__(self):
        self.conns = []          # connected, in order
        self.windows = []        # (name, conn, toplevel)
        self.destroyed = set()
        self.taken = set()       # window names anywhere in the program
        self.ovr = set()         # override-redirect now (create or, attr)
        self.io = set()          # InputOnly
        self.parent = {}         # window -> parent name (track)
        self.saved = {}          # window -> connection whose save-set has it

    def _set_top(self, w, top):
        self.windows = [(n, c, top if n == w else t) for n, c, t in self.windows]

    def _below(self, w):
        """w's descendants."""
        out, todo = set(), [w]
        while todo:
            p = todo.pop()
            for n, _c, _t in self.windows:
                if self.parent.get(n) == p and n not in out:
                    out.add(n)
                    todo.append(n)
        return out

    def destroy(self, w):
        self.destroyed.add(w)
        self.destroyed.update(self._below(w))

    def close(self, conn):
        """conn's connection closes: windows of its save-set inside its
        windows go back to the root, then its windows go."""
        if conn in self.conns:
            self.conns.remove(conn)
        mine = [n for n, c, _t in self.windows if c == conn]
        inside = set()
        for w in mine:
            inside |= self._below(w)
        for w in inside:
            if self.saved.get(w) == conn and self.owner(w) != conn:
                self.parent[w] = "root"
                self._set_top(w, True)
        for w in mine:
            self.destroy(w)

    @classmethod
    def of(cls, prog, upto=None, track=False):
        st = cls()
        for i, l in enumerate(prog.lines):
            if l.kind != "x11" or not l.fields:
                continue
            f = l.fields
            if f[0] == "create" and len(f) >= 3:
                st.taken.add(f[2])
            if upto is not None and i >= upto:
                continue
            if f[0] == "connect" and len(f) == 2 and f[1] not in st.conns:
                st.conns.append(f[1])
            elif f[0] == "disconnect" and len(f) == 2 and f[1] in st.conns:
                if track:
                    st.close(f[1])
                else:
                    st.conns.remove(f[1])
            elif f[0] == "create" and len(f) >= 8:
                st.windows.append((f[2], f[1], f[3] == "root"))
                st.parent[f[2]] = f[3]
                if "or" in f[8:]:
                    st.ovr.add(f[2])
                if "io" in f[8:]:
                    st.io.add(f[2])
            elif track and f[0] == "reparent" and len(f) >= 5:
                st.parent[f[1]] = f[2]
                st._set_top(f[1], f[2] == "root")
                by = [x[3:] for x in f[5:] if x.startswith("by=")]
                if by and "save" in f[5:]:
                    st.saved[f[1]] = by[0]
            elif f[0] == "attr" and len(f) == 3 and f[2] in ("or=0", "or=1"):
                (st.ovr.add if f[2] == "or=1" else st.ovr.discard)(f[1])
            elif f[0] == "destroy" and len(f) == 2:
                if track:
                    st.destroy(f[1])
                else:
                    st.destroyed.add(f[1])
            elif f[0] == "killserver":
                # the X server is gone (the client frees every connection
                # and forgets the windows); a new one takes new clients
                st.conns = []
                st.destroyed.update(w for w, _c, _t in st.windows)
            elif f[0] == "killclient" and len(f) == 3:
                # the client that created the window is gone, with its
                # windows
                v = st.owner(f[2])
                if v in st.conns and track:
                    st.close(v)
                elif v in st.conns:
                    st.conns.remove(v)
                    st.destroyed.update(w for w, c, _t in st.windows if c == v)
        return st

    def owner(self, w):
        """The connection that created window w (the latest such), or None."""
        return next((c for n, c, _t in reversed(self.windows) if n == w), None)

    def live(self, toplevel=None):
        return [w for w, c, top in self.windows
                if c in self.conns and w not in self.destroyed
                and (toplevel is None or top == toplevel)]

    def any_window(self):
        return [w for w, _c, _t in self.windows]

    def new_name(self):
        used = {w for w, _c, _t in self.windows} | self.taken
        i = len(used)
        while "xw%d" % i in used:
            i += 1
        return "xw%d" % i


def X(*fields):
    return Line("x11", [str(f) for f in fields])


class X11Gen:
    def __init__(self, weight=6, input=False, kill=False, structure=False):
        self.weight = weight
        self.input = input
        self.kill = kill
        self.structure = structure
        self._wait_ok = True     # structure: the program may wait more

    # ---- properties -------------------------------------------------------

    def prop_line(self, rng, w, st):
        """One property set (or delete) on window w."""
        others = st.any_window() or [w]
        r = rng.random()
        kind = rng.choice([
            "title", "title", "class", "role", "startup", "pid", "transient",
            "type", "type", "protocols", "state", "state", "hints", "hints",
            "normal", "normal", "motif", "strut", "opacity", "icon", "delete"])
        if kind == "title":
            atom, typ = rng.choice([("WM_NAME", "STRING"), ("_NET_WM_NAME", "UTF8_STRING"),
                                    ("WM_NAME", "UTF8_STRING"), ("WM_NAME", "COMPOUND_TEXT")])
            return X("prop", w, atom, typ, 8, sval(rng.choice(TITLES)))
        if kind == "class":
            v = rng.choice(["xterm\x00XTerm\x00", "wlfz\x00Wlfz\x00", "only-instance",
                            "\x00\x00", "a" * 200 + "\x00" + "B" * 200 + "\x00"])
            return X("prop", w, "WM_CLASS", "STRING", 8, sval(v))
        if kind == "role":
            return X("prop", w, "WM_WINDOW_ROLE", "STRING", 8,
                     sval(rng.choice(["browser", "pop-up", "", "r" * 300])))
        if kind == "startup":
            return X("prop", w, "_NET_STARTUP_ID", "UTF8_STRING", 8,
                     sval(rng.choice(["wlfz-1_TIME0", "", "id" * 100])))
        if kind == "pid":
            return X("prop", w, "_NET_WM_PID", "CARDINAL", 32,
                     rng.choice([1, 0, 4194304, 2147483647, 4294967295]))
        if kind == "transient":
            tgt = rng.choice(others + ["root", "none", w])
            return X("prop", w, "WM_TRANSIENT_FOR", "WINDOW", 32, "w:" + tgt)
        if kind == "type":
            n = rng.choice([1, 1, 1, 2, 3])
            atoms = ["a:_NET_WM_WINDOW_TYPE_" + rng.choice(WINDOW_TYPES) for _ in range(n)]
            if rng.random() < 0.1:
                atoms.append("a:_KDE_NET_WM_WINDOW_TYPE_OVERRIDE")
            return X("prop", w, "_NET_WM_WINDOW_TYPE", "ATOM", 32, *atoms)
        if kind == "protocols":
            k = rng.randint(0, len(PROTOCOLS))
            return X("prop", w, "WM_PROTOCOLS", "ATOM", 32,
                     *["a:" + p for p in rng.sample(PROTOCOLS, k)])
        if kind == "state":
            n = rng.choice([0, 1, 1, 2, 3])
            return X("prop", w, "_NET_WM_STATE", "ATOM", 32,
                     *["a:_NET_WM_STATE_" + rng.choice(STATES) for _ in range(n)])
        if kind == "hints":
            # flags: InputHint 1, StateHint 2, IconPixmap 4, IconWindow 8,
            # IconPosition 16, IconMask 32, WindowGroup 64, UrgencyHint 256
            flags = rng.choice([0, 1, 256, 257, 3, 67, 0x1ff, 0xffffffff])
            words = [flags, rng.choice([0, 1]), rng.choice([0, 1, 3]), 0, 0, 0, 0, 0,
                     "w:" + rng.choice(others)]
            n = 9 if rng.random() < 0.85 else rng.choice([0, 1, 2, 5, 8])
            return X("prop", w, "WM_HINTS", rng.choice(["WM_HINTS", "WM_HINTS", "ATOM"]),
                     32, *words[:n])
        if kind == "normal":
            # flags: USPosition 1, USSize 2, PPosition 4, PSize 8, PMinSize 16,
            # PMaxSize 32, PResizeInc 64, PAspect 128, PBaseSize 256, PWinGravity 512
            flags = rng.choice([16, 32, 48, 0x30 | 0x100, 0x3ff, 4 | 8, 0, 0xffffffff])
            mn = (_size(rng), _size(rng))
            mx = (_size(rng), _size(rng)) if rng.random() < 0.5 else mn
            words = [flags, _pos(rng), _pos(rng), _size(rng), _size(rng),
                     mn[0], mn[1], mx[0], mx[1],
                     rng.choice([0, 1, 8, 10]), rng.choice([0, 1, 16, 20]),
                     rng.choice([0, 1, 4, 16]), rng.choice([0, 1, 3, 9]),
                     rng.choice([0, 1, 4, 16]), rng.choice([0, 1, 3, 9]),
                     rng.choice([0, 2, 100]), rng.choice([0, 2, 100]),
                     rng.choice([0, 1, 5, 10, 11])]
            n = 18 if rng.random() < 0.85 else rng.choice([0, 5, 9, 15, 17])
            return X("prop", w, "WM_NORMAL_HINTS", "WM_SIZE_HINTS", 32, *words[:n])
        if kind == "motif":
            words = [rng.choice([0, 1, 2, 3]), rng.choice([0, 1, 0x3e]),
                     rng.choice([0, 1, 0x7e]), 0, 0]
            return X("prop", w, "_MOTIF_WM_HINTS", "_MOTIF_WM_HINTS", 32,
                     *words[:rng.choice([5, 5, 3, 1])])
        if kind == "strut":
            words = [rng.choice([0, 30]) for _ in range(4)] + [rng.choice([0, 1279]) for _ in range(8)]
            return X("prop", w, "_NET_WM_STRUT_PARTIAL", "CARDINAL", 32,
                     *words[:rng.choice([12, 12, 4])])
        if kind == "opacity":
            return X("prop", w, "_NET_WM_WINDOW_OPACITY", "CARDINAL", 32,
                     rng.choice([0, 0x7fffffff, 0xffffffff]))
        if kind == "icon":
            iw, ih = rng.choice([(1, 1), (2, 2), (16, 16), (0, 0), (4, 1)])
            npix = rng.choice([iw * ih, 0, 1]) if iw * ih <= 4 else rng.choice([0, 4])
            return X("prop", w, "_NET_WM_ICON", "CARDINAL", 32, iw, ih,
                     *[0xff00ff00] * npix)
        return X("delprop", w, rng.choice([
            "WM_NAME", "_NET_WM_NAME", "WM_HINTS", "WM_NORMAL_HINTS", "WM_TRANSIENT_FOR",
            "_NET_WM_WINDOW_TYPE", "_NET_WM_STATE", "WM_PROTOCOLS", "WM_CLASS",
            "_MOTIF_WM_HINTS", "_NET_STARTUP_ID", "_NET_WM_PID"]))

    # ---- client messages --------------------------------------------------

    def msg_line(self, rng, conn, w, st):
        others = st.any_window() or [w]
        about = w if rng.random() < 0.85 else rng.choice(others + ["root", "none", "123456"])
        kind = rng.choice(["state", "state", "state", "moveresize", "moveresize", "active",
                           "close", "change_state", "ping", "startup", "surface"])
        if kind == "state":
            action = rng.choice([0, 1, 1, 2])
            p1 = "a:_NET_WM_STATE_" + rng.choice(STATES)
            p2 = "a:_NET_WM_STATE_" + rng.choice(STATES) if rng.random() < 0.3 else 0
            return X("msg", conn, about, "_NET_WM_STATE", action, p1, p2, rng.choice([1, 2]), 0)
        if kind == "moveresize":
            # 0-7 resize edges, 8 move, 9/10 keyboard size/move, 11 cancel
            d = rng.randint(0, 11)
            return X("msg", conn, about, "_NET_WM_MOVERESIZE", _pos(rng), _pos(rng), d,
                     rng.choice([1, 0, 3]), 1)
        if kind == "active":
            return X("msg", conn, about, "_NET_ACTIVE_WINDOW", rng.choice([1, 2, 0]), 0,
                     "w:" + rng.choice(others + ["none"]), 0, 0)
        if kind == "close":
            return X("msg", conn, about, "_NET_CLOSE_WINDOW", 0, rng.choice([1, 2]), 0, 0, 0)
        if kind == "change_state":
            return X("msg", conn, about, "WM_CHANGE_STATE", rng.choice([3, 3, 1, 0]), 0, 0, 0, 0)
        if kind == "ping":
            return X("msg", conn, "root", "WM_PROTOCOLS", "a:_NET_WM_PING", 0, "w:" + w, 0, 0)
        if kind == "startup":
            first = rng.random() < 0.6
            text = rng.choice(["remove: ID=wlfz-1_TIME0", "new: ID=wlfz-1 NAME=x",
                               "change: ID=", "x" * 20])
            chunk = text[:20] if first else text[20:40] + "\x00"
            return X("msg", conn, about,
                     "_NET_STARTUP_INFO_BEGIN" if first else "_NET_STARTUP_INFO",
                     "fmt=8", sval(chunk))
        # an X client can forge the messages Xwayland sends the WM to pair
        # a window with its wl_surface
        return X("msg", conn, about, rng.choice(["WL_SURFACE_SERIAL", "WL_SURFACE_ID"]),
                 rng.choice([1, 2, 3, 100]), 0, 0, 0, 0)

    def configure_line(self, rng, w, st):
        keys = rng.sample(["x", "y", "w", "h", "bw", "stack"], rng.randint(1, 4))
        fields = []
        for k in keys:
            if k in ("x", "y"):
                fields.append("%s=%d" % (k, _pos(rng)))
            elif k in ("w", "h"):
                fields.append("%s=%d" % (k, _size(rng)))
            elif k == "bw":
                fields.append("bw=%d" % rng.choice([0, 1, 5]))
            else:
                fields.append("stack=" + rng.choice(["above", "below", "topif", "bottomif",
                                                     "opposite"]))
                if rng.random() < 0.3 and st.any_window():
                    fields.append("sibling=" + rng.choice(st.any_window()))
        return X("configure", w, *fields)

    # ---- sequences --------------------------------------------------------

    def window_snippet(self, rng, st, kind=None):
        """create + properties + map + sync for one new window (of a
        random kind, unless `kind` is given)."""
        out = []
        conn = st.conns[0] if st.conns and rng.random() < 0.8 else None
        if conn is None:
            free = [c for c in CONNS if c not in st.conns]
            if not free:
                conn = rng.choice(st.conns)
            else:
                conn = free[0]
                out.append(X("connect", conn))
                st.conns.append(conn)
        name = st.new_name()
        st.taken.add(name)
        tops = st.live(toplevel=True)
        kind = kind or rng.choice(["normal", "normal", "normal", "dialog", "popup", "child", "io"])
        if kind == "child" and not tops:
            kind = "normal"
        parent = rng.choice(tops) if kind == "child" else "root"
        flags = []
        if kind == "popup":
            flags.append("or")
        elif kind == "io":
            flags.append("io")
        # input: a menu like dmenu's, which has no window type (so the
        # compositor focuses it on map) and takes the keyboard
        grabber = False
        if self.input:
            if rng.random() < 0.4:
                flags.append("ev=" + rng.choice(EV_MASKS))
            grabber = kind in ("popup", "normal") and rng.random() < 0.35
        out.append(X("create", conn, name, parent, _pos(rng) if kind == "popup" else 0,
                     _pos(rng) if kind == "popup" else 0, _size(rng), _size(rng), *flags))
        st.windows.append((name, conn, parent == "root"))
        if kind == "popup":
            st.ovr.add(name)
        elif kind == "io":
            st.io.add(name)
        st.parent[name] = parent
        if kind == "dialog":
            out.append(X("prop", name, "_NET_WM_WINDOW_TYPE", "ATOM", 32,
                         "a:_NET_WM_WINDOW_TYPE_DIALOG"))
            if tops:
                out.append(X("prop", name, "WM_TRANSIENT_FOR", "WINDOW", 32,
                             "w:" + rng.choice(tops)))
        elif kind == "popup" and not (grabber and rng.random() < 0.6):
            out.append(X("prop", name, "_NET_WM_WINDOW_TYPE", "ATOM", 32,
                         "a:_NET_WM_WINDOW_TYPE_" + rng.choice(
                             ["POPUP_MENU", "TOOLTIP", "DROPDOWN_MENU", "COMBO", "DND"])))
        for _ in range(rng.choice([0, 1, 1, 2, 3])):
            out.append(self.prop_line(rng, name, st))
        out.append(X("map", name))
        if grabber:
            # a managed window is viewable only once the WM mapped it
            out.append(X("sync", conn))
            out.append(X("focus", name, "revert=" + rng.choice(["parent", "pointer", "none"])))
            out.append(X("grab", conn, rng.choice([name, name, "root"]), "kbd",
                         *(["owner"] if rng.random() < 0.5 else [])))
        out.append(X("sync", conn))
        return out

    def startup_info_lines(self, rng, conn, w):
        """Multi-part _NET_STARTUP_INFO_BEGIN + _NET_STARTUP_INFO messages:
        20-byte chunks, NUL-terminated, on the same window."""
        msg = rng.choice(STARTUP_MSGS).encode("utf-8") + b"\x00"
        out = []
        for off in range(0, len(msg), 20):
            chunk = msg[off:off + 20]
            atom = "_NET_STARTUP_INFO_BEGIN" if off == 0 else "_NET_STARTUP_INFO"
            out.append(X("msg", conn, w, atom, "fmt=8", sval(chunk)))
        return out

    def cursor_line(self, rng, conn, w):
        kind = rng.choice(["font", "font", "pixmap", "none", "hide", "show"])
        if kind == "font":
            return X("cursor", w, "font", rng.choice(CURSOR_GLYPHS))
        if kind == "pixmap":
            return X("cursor", w, "pixmap")
        if kind == "none":
            return X("cursor", w, "none")
        where = w if rng.random() < 0.7 else "root"
        return X("hidecursor" if kind == "hide" else "showcursor", conn, where)

    def shape_line(self, rng, w):
        r = rng.random()
        if r < 0.15:
            return X("shape", w, "select", rng.choice([0, 1]))
        kind = rng.choice(["input", "input", "bounding", "clip"])
        if r < 0.35:
            return X("shape", w, kind, "none")
        if r < 0.5:
            return X("shape", w, kind, "empty")
        rects = rng.sample(SHAPE_RECTS, rng.randint(1, 3))
        return X("shape", w, kind, *rects)

    def dndtarget_line(self, rng, conn, w):
        if rng.random() < 0.12:
            return X("dndtarget", conn, "none")
        acc = rng.choice([1, 1, 1, 0])
        act = rng.choice(DND_ACTIONS)
        fin = rng.choice([1, 1, 0])
        return X("dndtarget", conn, w, "accept=%d" % acc, "action=%s" % act, "finish=%d" % fin)

    def input_line(self, rng, conn, w, st):
        """One input op of an X client (input=True only)."""
        kind = rng.choice(["grab_kbd", "grab_kbd", "grab_ptr", "grab_ptr", "ungrab", "focus",
                           "focus", "select", "warp", "cursor", "hide_show"])
        where = w if rng.random() < 0.75 else "root"
        if kind == "grab_kbd":
            return X("grab", conn, where, "kbd", *(["owner"] if rng.random() < 0.5 else []))
        if kind == "grab_ptr":
            extra = ["owner"] if rng.random() < 0.5 else []
            if rng.random() < 0.3:
                extra.append("confine=" + rng.choice([w, "root"]))
            extra.append("ev=" + rng.choice(PTR_MASKS))
            if rng.random() < 0.5:
                cm = rng.choice(["font:%d" % rng.choice(CURSOR_GLYPHS), "pixmap", "none"])
                extra.append("cursor=" + cm)
            return X("grab", conn, where, "ptr", *extra)
        if kind == "ungrab":
            return X("ungrab", conn, rng.choice(["kbd", "ptr"]))
        if kind == "focus":
            return X("focus", w, "revert=" + rng.choice(["parent", "pointer", "none"]))
        if kind == "select":
            return X("select", conn, where, rng.choice(EV_MASKS))
        if kind == "cursor":
            return self.cursor_line(rng, conn, w)
        if kind == "hide_show":
            return X(rng.choice(["hidecursor", "showcursor"]), conn, where)
        return X("warp", conn, where, rng.choice(WARP), rng.choice(WARP))

    def single(self, rng, st):
        wins = st.live()
        if not wins:
            return self.window_snippet(rng, st)
        w = rng.choice(wins)
        conn = next(c for n, c, _t in st.windows if n == w)
        if self.input and rng.random() < 0.25:
            out = [self.input_line(rng, conn, w, st)]
            if rng.random() < 0.6:
                out.append(X("sync", conn))
            return out
        r = rng.random()
        if r < 0.30:
            out = [self.prop_line(rng, w, st)]
        elif r < 0.50:
            if rng.random() < 0.15:
                out = self.startup_info_lines(rng, conn, w)
            else:
                out = [self.msg_line(rng, conn, w, st)]
        elif r < 0.60:
            out = [self.configure_line(rng, w, st)]
        elif r < 0.68:
            out = [self.shape_line(rng, w)]
        elif r < 0.76:
            out = [self.cursor_line(rng, conn, w)]
        elif r < 0.80:
            out = [self.dndtarget_line(rng, conn, w)]
        elif r < 0.88:
            out = [X(rng.choice(["map", "unmap", "unmap", "destroy"]), w)]
        elif r < 0.91:
            out = [X("focus", w)]
        elif r < 0.93:
            tops = [t for t in st.live(toplevel=True) if t != w]
            out = [X("reparent", w, rng.choice(tops + ["root"]), _pos(rng), _pos(rng))]
        elif r < 0.97:
            sel = rng.choice(SELECTIONS)
            out = [rng.choice([X("selown", conn, sel, w), X("selown", conn, sel, "none"),
                               X("convsel", w, sel, rng.choice(TARGETS), "WLFZ_SEL")])]
        else:
            out = [X("disconnect", conn)]
        if rng.random() < 0.6:
            out.append(X("sync", conn))
        return out

    def kill_snippet(self, rng, st):
        """The X server dies while X toplevels are mapped (two, the newer
        one focused, or one), then usually a new X
        client maps a window on the restarted server."""
        out = []
        want = rng.choice([1, 2, 2])
        while len(st.live(toplevel=True)) < want and len(st.windows) < MAX_WINDOWS:
            out += self.window_snippet(rng, st, kind="normal")
        tops = st.live(toplevel=True)
        if not tops:
            return out
        if rng.random() < 0.7:
            # the windows have been up a while: the compositor has mapped
            # their views (and focused the newer one)
            conn = next(c for n, c, _t in st.windows if n == tops[-1])
            out += [Line("wait", ["100"]), X("sync", conn)]
        if rng.random() < 0.65:
            out.append(X("killserver", rng.choice(["kill", "kill", "segv"])))
            st.conns = []
            st.destroyed.update(w for w, _c, _t in st.windows)
        else:
            # the server lives on without a window manager until its last
            # client is gone
            conn = next(c for n, c, _t in st.windows if n == tops[-1])
            out.append(X("killwm", conn))
        if rng.random() < 0.7:
            out += self.window_snippet(rng, st)
        return out

    def killclient_snippet(self, rng, st):
        """XKillClient on a client of the program, which usually starts
        again: by xkill (a connection of its own), by another client of
        the program, or by itself."""
        out = []
        if not st.live():
            out += self.window_snippet(rng, st, kind="normal")
        wins = st.live()
        tops = st.live(toplevel=True)
        victim = rng.choice(tops if tops and rng.random() < 0.8 else wins)
        vconn = st.owner(victim)
        if rng.random() < 0.6:
            # the victim's windows are up in the compositor
            out += [Line("wait", ["100"]), X("sync", vconn)]
        others = [c for c in st.conns if c != vconn]
        free = [c for c in XKILL_CONNS if c not in st.conns]
        r = rng.random()
        if r < 0.6 and free or r < 0.9 and not others and free:
            killer = free[0]
            out += [X("connect", killer), X("killclient", killer, victim),
                    X("disconnect", killer)]
        elif r < 0.9 and others:
            killer = rng.choice(others)
            out.append(X("killclient", killer, victim))
        else:
            out.append(X("killclient", vconn, victim))
        st.conns.remove(vconn)
        st.destroyed.update(w for w, c, _t in st.windows if c == vconn)
        if rng.random() < 0.5:
            # the killed program's slot, freed (else `connect` reaps it)
            out.append(X("disconnect", vconn))
        if st.conns and rng.random() < 0.5:
            out.append(X("sync", rng.choice(st.conns)))
        if rng.random() < 0.6:
            # started again
            out += self.window_snippet(rng, st)
        return out

    # ---- window structure (structure=True) --------------------------------

    def _settle(self, rng, conn, ms=50):
        """Let the compositor act on what came before (its view mapped or
        unmapped): a wait, while the program has time for it, and a round
        trip."""
        out = []
        if self._wait_ok and rng.random() < 0.7:
            out.append(Line("wait", [str(ms)]))
        out.append(X("sync", conn))
        return out

    def _conn(self, st, out, name):
        if name not in st.conns:
            out.append(X("connect", name))
            st.conns.append(name)
        return name

    def _managed(self, st, conn=None):
        """Live toplevels that are not override-redirect (of conn)."""
        return [w for w in st.live(toplevel=True) if w not in st.ovr and
                w not in st.io and (conn is None or st.owner(w) == conn)]

    def _new_top(self, rng, st, out, conn, w, h, title=None, mapped=True, wtype=None):
        """A new managed toplevel of conn: create, a title, map, sync."""
        name = st.new_name()
        st.taken.add(name)
        out.append(X("create", conn, name, "root", 0, 0, w, h))
        st.windows.append((name, conn, True))
        st.parent[name] = "root"
        if title:
            out.append(X("prop", name, "_NET_WM_NAME", "UTF8_STRING", 8, sval(title)))
        if wtype:
            out.append(X("prop", name, "_NET_WM_WINDOW_TYPE", "ATOM", 32,
                         "a:_NET_WM_WINDOW_TYPE_" + wtype))
        if mapped:
            out += [X("map", name), X("sync", conn)]
        return name

    def _pick_top(self, rng, st, out, conn=None, mapped=True):
        """A managed toplevel (of conn): an existing one or a new one."""
        tops = self._managed(st, conn)
        if tops and rng.random() < 0.6:
            return rng.choice(tops)
        if conn is None:
            conn = self._conn(st, out, st.conns[0] if st.conns else CONNS[0])
        return self._new_top(rng, st, out, conn, rng.choice([300, 400, 640]),
                             rng.choice([200, 300, 480]), mapped=mapped)

    def size_hints(self, rng):
        """WM_NORMAL_HINTS words of a real client and the (min, max, base,
        inc) they say: a terminal (base + cells), a fixed-size dialog, a
        window with a minimum, or a video player keeping its aspect."""
        kind = rng.choice(["term", "term", "fixed", "min", "min", "aspect"])
        base, inc, mx = (0, 0), (1, 1), None
        flags = 16 | 8                                  # PMinSize, PSize
        if kind == "term":
            base = rng.choice([(4, 4), (2, 19), (22, 22)])
            inc = rng.choice([(6, 13), (8, 16), (10, 20), (7, 15)])
            mn = (base[0] + inc[0], base[1] + inc[1])
            flags |= 64 | 256                           # PResizeInc, PBaseSize
        elif kind == "fixed":
            mn = mx = (rng.choice([300, 400, 450]), rng.choice([150, 200, 320]))
            flags |= 32
        else:
            mn = (rng.choice([100, 200, 320, 640]), rng.choice([50, 100, 240, 480]))
            if rng.random() < 0.4:
                mx = (rng.choice([800, 1280, 1920]), rng.choice([600, 800, 1080]))
                flags |= 32
        asp = (0, 0, 0, 0)
        if kind == "aspect":
            asp = rng.choice([(16, 9, 16, 9), (4, 3, 16, 9), (1, 1, 1, 1)])
            flags |= 128
        if rng.random() < 0.2:
            flags |= rng.choice([1, 2, 4, 512])         # US/P position, gravity
        m = mx or (0, 0)
        words = [flags, 0, 0, 640, 480, mn[0], mn[1], m[0], m[1], inc[0], inc[1],
                 *asp, base[0], base[1], rng.choice([1, 1, 5, 10])]
        return words, mn, mx, base, inc

    def _hint_sizes(self, rng, mn, mx, base, inc):
        """Sizes a client asks for under these hints: in bounds, cells of a
        terminal, under the minimum, over the maximum."""
        r = rng.random()
        if r < 0.3 and inc != (1, 1):
            return (base[0] + inc[0] * rng.choice([80, 100, 132]),
                    base[1] + inc[1] * rng.choice([24, 25, 50]))
        if r < 0.5:
            return (max(1, mn[0] - rng.choice([1, 50, mn[0] - 1])),
                    max(1, mn[1] - rng.choice([1, 20, mn[1] - 1])))
        if r < 0.65 and mx:
            return mx[0] + rng.choice([1, 100]), mx[1] + rng.choice([1, 100])
        hi = mx or (1920, 1080)
        return (rng.randint(mn[0], max(mn[0], hi[0])),
                rng.randint(mn[1], max(mn[1], hi[1])))

    def hints_snippet(self, rng, st):
        """Size hints, then ConfigureRequests in and out of them (the hints
        set before map, or changed while mapped as a terminal does on a
        font change)."""
        out = []
        words, mn, mx, base, inc = self.size_hints(rng)
        premap = rng.random() < 0.5
        if premap:
            conn = self._conn(st, out, st.conns[0] if st.conns else CONNS[0])
            w = self._new_top(rng, st, out, conn, 640, 480, mapped=False)
        else:
            w = self._pick_top(rng, st, out)
        out.append(X("prop", w, "WM_NORMAL_HINTS", "WM_SIZE_HINTS", 32, *words))
        conn = st.owner(w)
        if premap:
            sz = self._hint_sizes(rng, mn, mx, base, inc)
            out += [X("configure", w, "w=%d" % sz[0], "h=%d" % sz[1]), X("map", w)]
            out += self._settle(rng, conn)
        for _ in range(rng.randint(1, 4)):
            sz = self._hint_sizes(rng, mn, mx, base, inc)
            f = ["w=%d" % sz[0], "h=%d" % sz[1]]
            if rng.random() < 0.3:
                f = ["x=%d" % _pos(rng), "y=%d" % _pos(rng)] + f
            out.append(X("configure", w, *f))
            if rng.random() < 0.4:
                out.append(X("sync", conn))
        if rng.random() < 0.3:
            out.append(X("getgeom", w))
        out.append(X("sync", conn))
        return out

    def storm_snippet(self, rng, st):
        """Many ConfigureRequests in a row, without waiting for the WM: a
        window animating its size or position (games, Wine, a toolkit
        settling its layout), mixed with unmap and map, from before the
        first map or while mapped."""
        out = []
        premap = rng.random() < 0.35
        if premap:
            conn = self._conn(st, out, st.conns[0] if st.conns else CONNS[0])
            w = self._new_top(rng, st, out, conn, 640, 480, mapped=False)
        else:
            w = self._pick_top(rng, st, out)
            conn = st.owner(w)
        x, y = rng.choice([(0, 0), (100, 100), (300, 200)])
        ww, hh = rng.choice([(640, 480), (400, 300), (800, 600)])
        dx, dy = rng.choice([(0, 0), (10, 10), (-5, 3), (40, 0)])
        dw, dh = rng.choice([(0, 0), (16, 9), (-10, -10), (100, 60)])
        mapped = not premap
        for i in range(rng.randint(3, 10)):
            x, y = x + dx, y + dy
            ww, hh = max(1, ww + dw), max(1, hh + dh)
            f = []
            if dx or dy or rng.random() < 0.3:
                f += ["x=%d" % x, "y=%d" % y]
            if dw or dh or not f:
                f += ["w=%d" % ww, "h=%d" % hh]
            if rng.random() < 0.1:
                f.append("bw=%d" % rng.choice([0, 1, 2]))
            if rng.random() < 0.08:
                f.append("stack=" + rng.choice(["above", "below"]))
            out.append(X("configure", w, *f))
            r = rng.random()
            if r < 0.15 or (premap and i == 1):
                out.append(X("unmap" if mapped else "map", w))
                mapped = not mapped
            elif r < 0.2:
                out.append(X("sync", conn))
        if not mapped and rng.random() < 0.7:
            out.append(X("map", w))
        out += self._settle(rng, conn)
        if rng.random() < 0.3:
            out.append(X("getgeom", w))
        return out

    def orflip_snippet(self, rng, st):
        """override-redirect changed on a window (ChangeWindowAttributes),
        as toolkits reuse a window as a popup or back: the WM learns of it
        only from the next map, configure or reparent, so one follows."""
        out = []
        ors = [w for w in st.live(toplevel=True) if w in st.ovr and w not in st.io]
        if ors and rng.random() < 0.35:
            w = rng.choice(ors)
        else:
            w = self._pick_top(rng, st, out)
            out += self._settle(rng, st.owner(w))
        conn = st.owner(w)
        for _ in range(rng.choice([1, 1, 1, 2, 3])):
            v = "or=0" if w in st.ovr else "or=1"
            r = rng.random()
            if r < 0.6:
                # the usual way: unmapped while it changes
                out += [X("unmap", w), X("attr", w, v)]
                if rng.random() < 0.5:
                    out.append(X("configure", w, "x=%d" % _pos(rng), "y=%d" % _pos(rng),
                                 "w=%d" % rng.choice([150, 200, 640]),
                                 "h=%d" % rng.choice([100, 300, 480])))
                out.append(X("map", w))
            elif r < 0.85:
                # while mapped: the next ConfigureNotify carries it
                out += [X("attr", w, v), X("configure", w, "x=%d" % _pos(rng),
                                           "y=%d" % _pos(rng))]
                if rng.random() < 0.5:
                    out += [X("unmap", w), X("map", w)]
            else:
                out += [X("attr", w, v), X("unmap", w), X("map", w)]
            (st.ovr.add if v == "or=1" else st.ovr.discard)(w)
            out += self._settle(rng, conn)
        return out

    def adopt_snippet(self, rng, st):
        """A client's managed window adopted into another client's window
        (tabbed, a Qt window container, an XEmbed embedder), which adds it
        to its save-set; then released to the root, or the embedder goes
        away with it inside."""
        out = []
        a = self._conn(st, out, CONNS[0])
        b = self._conn(st, out, CONNS[1])
        if rng.random() < 0.5:
            a, b = b, a
        e = self._pick_top(rng, st, out, conn=a)
        c = self._pick_top(rng, st, out, conn=b) if rng.random() < 0.8 else None
        if c is None:
            # an override-redirect popup (old Java and Wine reparent those)
            c = st.new_name()
            st.taken.add(c)
            out += [X("create", b, c, "root", _pos(rng), _pos(rng), 200, 150, "or"),
                    X("map", c), X("sync", b)]
            st.windows.append((c, b, True))
            st.parent[c] = "root"
            st.ovr.add(c)
        out += self._settle(rng, b, 100)
        save = rng.random() < 0.7
        # a sync on the embedder's connection: b's next requests come
        # after the reparent (requests of two clients are not ordered)
        out += [X("reparent", c, e, 0, rng.choice([0, 20]), "by=" + a,
                  *(["save"] if save else [])), X("sync", a)]
        if rng.random() < 0.6:
            out.append(X("configure", c, "w=%d" % rng.choice([300, 640]),
                         "h=%d" % rng.choice([200, 460])))
        if rng.random() < 0.3:
            out.append(X("prop", c, "_XEMBED_INFO", "_XEMBED_INFO", 32, 0, 1))
        out.append(X("sync", a))
        out += self._settle(rng, b)
        r = rng.random()
        if r < 0.35:
            # released (tabbed's detach, the embedder quitting cleanly)
            out += [X("reparent", c, "root", _pos(rng), _pos(rng), "by=" + a), X("sync", a)]
            if rng.random() < 0.5:
                out.append(X("map", c))
            out += self._settle(rng, b)
        elif r < 0.65:
            # the embedder dies: with a save-set, c goes back to the root
            # and is mapped
            if self.kill and rng.random() < 0.5:
                out.append(X("killclient", b, e))
            out.append(X("disconnect", a))
            st.conns.remove(a)
            st.destroyed.update(w for w, cc, _t in st.windows if cc == a)
            if not save:
                st.destroyed.add(c)
            out += self._settle(rng, b, 100)
        elif r < 0.8:
            # the embedder's window goes, c with it (a save-set is only
            # for a closing connection)
            out += [X("destroy", e), X("sync", a)]
            st.destroyed.update((e, c))
            out += self._settle(rng, b)
        elif r < 0.9:
            out += [X(rng.choice(["unmap", "destroy"]), c), X("sync", b)]
        return out

    def into_snippet(self, rng, st):
        """A client creating its window inside another client's window
        (xterm -into, st -w, mpv --wid), then resized with it, detached to
        the root, or gone with the embedder."""
        out = []
        a = self._conn(st, out, CONNS[0])
        b = self._conn(st, out, CONNS[1])
        if rng.random() < 0.5:
            a, b = b, a
        e = self._pick_top(rng, st, out, conn=a)
        out += self._settle(rng, a)
        c = st.new_name()
        st.taken.add(c)
        out.append(X("create", b, c, e, 0, 0, rng.choice([300, 640]), rng.choice([200, 480])))
        st.windows.append((c, b, False))
        st.parent[c] = e
        if rng.random() < 0.5:
            out.append(X("prop", c, "_XEMBED_INFO", "_XEMBED_INFO", 32, 0, 1))
        if rng.random() < 0.4:
            out.append(X("prop", c, "WM_NAME", "STRING", 8, sval("embedded")))
        out += [X("map", c), X("sync", b)]
        r = rng.random()
        if r < 0.35:
            ww, hh = rng.choice([(800, 600), (320, 240), (1, 1)])
            out += [X("configure", e, "w=%d" % ww, "h=%d" % hh),
                    X("configure", c, "w=%d" % ww, "h=%d" % hh), X("sync", a)]
        elif r < 0.6:
            # detached: now a child of the root, mapped, so the WM gets a
            # MapRequest for it
            out += [X("reparent", c, "root", _pos(rng), _pos(rng)), X("sync", b)]
        elif r < 0.8:
            out += [X("disconnect", a)] if rng.random() < 0.5 else [X("destroy", e)]
            if out[-1].fields[0] == "disconnect":
                st.conns.remove(a)
                st.destroyed.update(w for w, cc, _t in st.windows if cc == a)
            st.destroyed.update((e, c))
            out.append(X("sync", b))
        out += self._settle(rng, b)
        return out

    def tray_snippet(self, rng, st):
        """An XEmbed system tray (a client owning _NET_SYSTEM_TRAY_S0) and a
        tray icon of another client docking in it, then the icon
        withdrawn, gone, or the tray dying with the icon in its save-set
        (the icon is back on the root, mapped: a 22x22 window to manage)."""
        out = []
        a = self._conn(st, out, CONNS[0])
        b = self._conn(st, out, CONNS[1])
        if rng.random() < 0.5:
            a, b = b, a
        t = self._new_top(rng, st, out, a, rng.choice([200, 400]), rng.choice([22, 24, 32]),
                          title="tray", wtype=rng.choice(["DOCK", "DOCK", "NORMAL"]),
                          mapped=False)
        if rng.random() < 0.5:
            out.append(X("prop", t, "_NET_SYSTEM_TRAY_ORIENTATION", "CARDINAL", 32, 0))
        out += [X("map", t), X("sync", a),
                X("selown", a, "_NET_SYSTEM_TRAY_S0", t),
                X("msg", a, "root", "MANAGER", "to=root", "mask=notify",
                  0, "a:_NET_SYSTEM_TRAY_S0", "w:" + t, 0, 0)]
        i = st.new_name()
        st.taken.add(i)
        sz = rng.choice([16, 22, 22, 24, 48])
        out += [X("create", b, i, "root", 0, 0, sz, sz),
                X("prop", i, "_XEMBED_INFO", "_XEMBED_INFO", 32, 0, rng.choice([1, 1, 0])),
                X("prop", i, "WM_CLASS", "STRING", 8, sval("applet\x00Applet\x00")),
                X("msg", b, t, "_NET_SYSTEM_TRAY_OPCODE", "to=" + t, "mask=none",
                  0, 0, "w:" + i, 0, 0),
                X("sync", b)]
        st.windows.append((i, b, True))
        st.parent[i] = "root"
        out += [X("reparent", i, t, rng.choice([0, 22]), 0, "by=" + a, "save"),
                X("msg", a, i, "_XEMBED", "to=" + i, "mask=none", 0, 0, 0, "w:" + t, 0),
                X("sync", a), X("map", i)]
        out += self._settle(rng, b, 100)
        r = rng.random()
        if r < 0.4:
            # the tray dies (crashes: xkill, or its connection closes)
            if self.kill and rng.random() < 0.5:
                out.append(X("killclient", b, t))
            out.append(X("disconnect", a))
            st.conns.remove(a)
            st.destroyed.update(w for w, cc, _t in st.windows if cc == a)
            out += self._settle(rng, b, 100)
            if rng.random() < 0.5:
                out.append(X("getprop", i, "WM_STATE"))
        elif r < 0.55:
            # the icon asks to be hidden: the tray unmaps it
            out += [X("prop", i, "_XEMBED_INFO", "_XEMBED_INFO", 32, 0, 0),
                    X("unmap", i), X("sync", b)]
        elif r < 0.7:
            out += [X("destroy", i), X("sync", b)]
            st.destroyed.add(i)
        elif r < 0.8:
            # the icon's program exits
            out.append(X("disconnect", b))
            st.conns.remove(b)
            st.destroyed.update(w for w, cc, _t in st.windows if cc == b)
            out += self._settle(rng, a)
        elif r < 0.9:
            # the tray gives up the selection (another tray replaces it)
            out += [X("selown", a, "_NET_SYSTEM_TRAY_S0", "none"), X("sync", a)]
        return out

    def shape_snippet(self, rng, st):
        """A mapped window whose input and bounding shapes change (rects,
        empty, reset to none) with ShapeSelectInput enabled."""
        out = []
        w = self._pick_top(rng, st, out)
        conn = st.owner(w)
        out.append(X("shape", w, "select", 1))
        for _ in range(rng.randint(1, 3)):
            out.append(self.shape_line(rng, w))
            out.append(X("sync", conn))
        if rng.random() < 0.5:
            out += [X("shape", w, rng.choice(["input", "bounding"]), "none"), X("sync", conn)]
        return out

    def struct_snippet(self, rng, st):
        kind = rng.choice(["hints", "hints", "storm", "storm", "orflip", "orflip",
                           "adopt", "adopt", "into", "tray", "tray", "shape"])
        return getattr(self, kind + "_snippet")(rng, st)

    # ---- program mutation -------------------------------------------------

    def _state(self, prog, upto):
        return XState.of(prog, upto=upto, track=self.structure)

    def _insert_point(self, rng, prog, after=None):
        idxs = [i for i, l in enumerate(prog.lines) if l.is_op]
        if after is not None:
            idxs = [i for i in idxs if i >= after]
        return (rng.choice(idxs) + 1) if idxs else len(prog.lines)

    def _x_lines(self, prog):
        return [i for i, l in enumerate(prog.lines) if l.kind == "x11"]

    def mutate(self, prog, rng):
        xl = self._x_lines(prog)
        if self.kill and rng.random() < KILL_P and \
                sum(1 for i in xl if prog.lines[i].fields[:1] in (["killserver"], ["killwm"])) \
                < MAX_KILLS:
            # after the X lines, so that their windows are up
            at = self._insert_point(rng, prog, after=xl[-1] if xl else None)
            prog.lines[at:at] = self.kill_snippet(rng, self._state(prog, upto=at))
            return
        if self.kill and rng.random() < KILLCLIENT_P and \
                sum(1 for i in xl if prog.lines[i].fields[:1] == ["killclient"]) \
                < MAX_KILLCLIENTS:
            at = self._insert_point(rng, prog, after=xl[-1] if xl else None)
            st = self._state(prog, upto=at)
            if len(st.windows) < MAX_WINDOWS:
                prog.lines[at:at] = self.killclient_snippet(rng, st)
                return
        if self.structure and rng.random() < STRUCT_P:
            at = self._insert_point(rng, prog, after=xl[-1] if xl and rng.random() < 0.7
                                    else None)
            st = self._state(prog, upto=at)
            if len(st.windows) + 3 <= MAX_WINDOWS:
                self._wait_ok = sum(int(l.fields[0]) for l in prog.lines if l.kind == "wait"
                                    and l.fields and l.fields[0].isdigit()) < STRUCT_WAIT_MS
                prog.lines[at:at] = self.struct_snippet(rng, st)
                return
        r = rng.random()
        if not xl or r < 0.3:
            # a new window somewhere after the last X line (or anywhere)
            at = self._insert_point(rng, prog, after=xl[-1] if xl and rng.random() < 0.7 else None)
            st = self._state(prog, upto=at)
            if len(st.windows) >= MAX_WINDOWS:
                return
            prog.lines[at:at] = self.window_snippet(rng, st)
            return
        if r < 0.8:
            # behaviour on existing windows, after they exist
            at = self._insert_point(rng, prog, after=rng.choice(xl))
            st = self._state(prog, upto=at)
            prog.lines[at:at] = self.single(rng, st)
            return
        if r < 0.92:
            self.reroll(rng, prog, rng.choice(xl))
            return
        # a sync after a random X line
        i = rng.choice(xl)
        st = self._state(prog, upto=i + 1)
        if st.conns:
            prog.lines.insert(i + 1, X("sync", rng.choice(st.conns)))

    def reroll(self, rng, prog, i):
        """Replace one x11 line by a fresh one of the same sub-command on the
        same window, or change one numeric value in it."""
        l = prog.lines[i]
        f = l.fields
        st = self._state(prog, upto=i)
        if f and f[0] == "prop" and len(f) >= 2:
            prog.lines[i] = self.prop_line(rng, f[1], st)
        elif f and f[0] == "msg" and len(f) >= 3 and f[1] in CONNS + ["x2", "x3"]:
            prog.lines[i] = self.msg_line(rng, f[1], f[2], st)
        elif f and f[0] == "configure" and len(f) >= 2:
            prog.lines[i] = self.configure_line(rng, f[1], st)
        elif f and f[0] == "killserver" and len(f) == 2:
            l.set_field(1, "segv" if f[1] == "kill" else "kill")
        elif f and f[0] == "attr" and len(f) == 3:
            l.set_field(2, "or=0" if f[2] == "or=1" else "or=1")
        elif f and f[0] == "cursor" and len(f) >= 2:
            conn = st.owner(f[1]) or (st.conns[0] if st.conns else "x0")
            prog.lines[i] = self.cursor_line(rng, conn, f[1])
        elif f and f[0] == "shape" and len(f) >= 2:
            prog.lines[i] = self.shape_line(rng, f[1])
        elif f and f[0] == "dndtarget" and len(f) >= 3 and f[1] in CONNS + ["x2", "x3"]:
            w = f[2] if f[2] != "none" else (st.live()[0] if st.live() else "none")
            prog.lines[i] = self.dndtarget_line(rng, f[1], w) if w != "none" else l
        elif self.structure and f and f[0] == "reparent" and len(f) >= 5 and \
                rng.random() < 0.5:
            # the other parent: root or another window
            l.set_field(2, rng.choice(["root"] + [w for w in st.live() if w != f[1]]))
        elif self.input and f and f[0] == "warp" and len(f) == 5:
            l.set_field(rng.choice([3, 4]), str(rng.choice(WARP + POS)))
        elif f and f[0] == "create" and len(f) >= 8:
            k = rng.choice([4, 5, 6, 7])
            l.set_field(k, str(_pos(rng) if k < 6 else _size(rng)))
        else:
            nums = [k for k, t in enumerate(f) if re.fullmatch(r"-?\d+", t)]
            if not nums:
                return
            k = rng.choice(nums)
            l.set_field(k, str(rng.choice(SIZES + POS + EDGE_SIZES)))

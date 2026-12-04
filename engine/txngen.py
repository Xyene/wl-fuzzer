"""Transaction timing for the mutator: toplevels whose client is slow to ack
configures (fuzz.py --txn-weight).

sway applies a layout change as a transaction. Each view whose size changes
gets a configure, and the change is applied once every such view has acked
its configure and committed, or when `txn_timeout` (200 ms) runs out
(`handle_timeout`). Changes made in the meantime collect in the next
transaction. While a transaction waits, the applied (`current`) tree lags
the pending one, and that is where stale-state bugs live: hit tests on
containers that left the tree, and use-after-frees when the timeout applies
a transaction whose containers are gone.

Programs ack explicitly (`req XS.ack_configure u:$ev:XS.configure.0`), and
the client reads events only at `roundtrip` and `dispatch`, so a client is
exactly as slow as its program. A snippet makes one mapped toplevel slow:

    opener      a command that resizes its window, so it gets a configure
    roundtrip   on its client: the configure arrives and stays unacked
    window      1-3 tree changes while the transaction waits: another
                window closes (xdg_toplevel.destroy) or its client quits,
                moves, `move scratchpad`, splits that get reaped, other
                windows that do ack, synth input, and a press made here
                and released after the resolution (a drag across it)
    resolution  what the slow toplevel does:
      late      waits past the timeout, then acks the configure it has
                and commits; the compositor has moved on to a newer one
      latest    gets a second configure (a focus change) and acks only
                the newest, as xdg-shell allows
      never     a hung client that stays connected: no ack, and its later
                acks in the program are dropped; half the time it waits
                past the timeout, so the timeout fires mid-program
      commit    acks at once but commits only after the window

Real clients do all of these: Chromium and other busy apps answer after
the timeout, toolkits ack only the newest configure, and a hung app keeps
its connection open. Only the waits cost wall time (about 230 ms with
sway's default timeout); `late` always waits and `never`/`commit` sometimes
do, and only within the mutator's wait budget, so keep the weight low.

Tree commands come from the target (`txn_ctl(rng, kind)`, see
targets/sway/txncmds.py); without it a snippet uses client-side closes only.
A program without a mapped toplevel first gets two, on two clients.
"""
from __future__ import annotations

from wlfz import Line, names_defined, quote

CLIENTS = ("c0", "c1", "c2", "c3")
FORMS = (("late", 3), ("latest", 3), ("never", 2), ("commit", 2))


class Top:
    """A toplevel in a program: names, client, and the op indices where it
    is mapped (a commit after an attach) and where it dies."""
    __slots__ = ("t", "xs", "surf", "client", "deco", "deco_at", "deco_end", "mapped", "end")

    def __init__(self, t, xs, surf, client):
        self.t, self.xs, self.surf, self.client = t, xs, surf, client
        self.deco = self.deco_at = self.deco_end = None   # its xdg-decoration
        self.mapped = None
        self.end = None

    def live_at(self, k):
        return self.mapped is not None and self.mapped < k and (self.end is None or k <= self.end)

    def deco_live_at(self, k):
        """Its decoration exists before line k (destroy it before the toplevel)."""
        return self.deco is not None and self.deco_at < k and \
            (self.deco_end is None or k <= self.deco_end)


def scan(prog):
    """(toplevels, connected(k), named): the program's xdg toplevels, a
    function giving the clients connected before line k, and every client
    the program names."""
    owner = {}
    xs_surf, tops, attached, decos = {}, {}, {}, {}
    named = set()
    events = []                       # (index, kind, client) for connected()
    for i, l in enumerate(prog.lines):
        if not l.is_op:
            continue
        f = l.fields
        if l.kind in ("connect", "disconnect", "bind", "bind!", "roundtrip", "dispatch") and f:
            named.add(f[0])
        if l.kind == "connect" and f:
            events.append((i, "connect", f[0]))
        elif l.kind == "disconnect" and f:
            events.append((i, "disconnect", f[0]))
            for t in tops.values():
                if t.client == f[0] and t.end is None:
                    t.end = i
        elif l.kind in ("bind", "bind!") and len(f) >= 3:
            owner[f[1]] = f[0]
        elif l.kind == "req" and f:
            host, _, req = f[0].partition(".")
            for nm in names_defined(l):
                owner[nm] = owner.get(host)
            news = [t.split(":")[1] for t in f[1:] if t.startswith("new:")]
            objs = [t[2:] for t in f[1:] if t.startswith("o:")]
            if req == "get_xdg_surface" and news and objs:
                xs_surf[news[0]] = objs[0]
            elif req == "get_toplevel" and news and host in xs_surf:
                tops[news[0]] = Top(news[0], host, xs_surf[host], owner.get(host))
            elif req == "get_toplevel_decoration" and news and objs and objs[0] in tops:
                t = tops[objs[0]]
                if t.deco is None:
                    t.deco, t.deco_at = news[0], i
                    decos[news[0]] = t
            elif req == "attach":
                attached[host] = bool(objs) and objs[0] not in ("null", "0")
            elif req == "commit" and host in attached:
                for t in tops.values():
                    if t.surf != host or t.end is not None:
                        continue
                    if attached[host] and t.mapped is None:
                        t.mapped = i
                    elif not attached[host] and t.mapped is not None:
                        t.end = i             # unmapped (a null buffer)
            elif req == "destroy":
                for t in tops.values():
                    if host in (t.t, t.xs, t.surf) and t.end is None:
                        t.end = i
                if host in decos and decos[host].deco_end is None:
                    decos[host].deco_end = i

    def connected(k):
        cs = set()
        for i, kind, d in events:
            if i >= k:
                break
            if kind == "connect":
                cs.add(d)
            elif kind == "disconnect":
                cs.discard(d)
        return cs

    return [t for t in tops.values() if t.client], connected, named


def total_wait(prog):
    w = 0
    for l in prog.lines:
        if l.kind == "wait" and l.fields:
            try:
                w += min(100, max(0, int(l.fields[0])))
            except ValueError:
                pass
    return w


def R(s):
    """`req` line from 'HOST.req ARGS...'."""
    return Line("req", s.split(" "))


class TxnGen:
    def __init__(self, weight=2, cmds=None, timeout_ms=200, wait_budget=400):
        self.weight = weight
        self.cmds = cmds                  # target txn_ctl(rng, kind) or None
        self.timeout_ms = timeout_ms      # the compositor's transaction timeout
        self.wait_budget = wait_budget    # mutate.Mutator.MAX_WAIT_MS

    # -- pieces ---------------------------------------------------------------

    def _ctl(self, rng, kind, ok):
        """Target commands of `kind` as ctl lines ([] if none or not allowed)."""
        if not self.cmds or not ok:
            return []
        cmds = self.cmds(rng, kind) or []
        if not all(ok(c) for c in cmds):
            return []
        return [Line("ctl", [quote(c)]) for c in cmds]

    def _drag(self, rng, ok):
        if not self.cmds or not ok:
            return [], []
        r = self.cmds(rng, "drag")
        if not r or not all(ok(c) for c in r[0] + r[1]):
            return [], []
        return ([Line("ctl", [quote(c)]) for c in r[0]],
                [Line("ctl", [quote(c)]) for c in r[1]])

    def _waits(self):
        need = self.timeout_ms + 30
        out = [Line("wait", ["100"]) for _ in range(need // 100)]
        if need % 100:
            out.append(Line("wait", [str(need % 100)]))
        return out

    @staticmethod
    def _ack(top):
        return [R("%s.ack_configure u:$ev!:%s.configure.0" % (top.xs, top.xs))]

    @staticmethod
    def _commit(top):
        return [R("%s.commit" % top.surf)]

    def _window_op(self, rng, slow, others, ok, closed, k):
        """One tree change while slow's transaction waits (inserted before
        line k of the program)."""
        alive = [o for o in others if o.t not in closed and o.client not in closed]
        choices = [(5, "tree")] if self.cmds and ok else []
        if alive:
            choices += [(3, "close"), (2, "ack")]
        if not choices:
            return []
        kind = rng.choices([k for _, k in choices], weights=[w for w, _ in choices])[0]
        if kind == "tree":
            return self._ctl(rng, "tree", ok)
        o = rng.choice(alive)
        if kind == "close":
            if o.client != slow.client and rng.random() < 0.3:
                closed.add(o.client)        # the other app quits
                return [Line("disconnect", [o.client])]
            closed.add(o.t)                 # the other app closes a window
            return ([R("%s.destroy" % o.deco)] if o.deco_live_at(k) else []) + \
                [R("%s.destroy" % o.t)]
        if o.client == slow.client:         # a roundtrip would read slow's configure
            return []
        # a sibling that does answer its configure
        return [Line("roundtrip", [o.client])] + self._ack(o) + self._commit(o)

    def snippet(self, rng, slow, others, ok=None, wait_ok=True, k=1 << 30):
        """(lines, form) making `slow` a slow client around a tree change,
        to insert before line k. Without room for waits, no `late`."""
        forms = [(f, w) for f, w in FORMS if wait_ok or f != "late"]
        form = rng.choices([f for f, _ in forms], weights=[w for _, w in forms])[0]
        out = self._ctl(rng, "open", ok) + [Line("roundtrip", [slow.client])]
        if form == "commit":
            out += self._ack(slow)
        press, release = self._drag(rng, ok) if rng.random() < 0.3 else ([], [])
        out += press
        closed = set()
        for _ in range(rng.randint(1, 3)):
            out += self._window_op(rng, slow, others, ok, closed, k)
        if release and rng.random() < 0.3:
            out, release = out + release, []      # released before the resolution
        waits = self._waits() if wait_ok else []
        if form == "late":
            out += waits + self._ack(slow) + self._commit(slow)
        elif form == "latest":
            out += self._ctl(rng, "focus", ok) + [Line("roundtrip", [slow.client])]
            out += self._ack(slow) + self._commit(slow)
        elif form == "never":
            out += waits if rng.random() < 0.5 else []
        else:
            out += (waits if rng.random() < 0.33 else []) + self._commit(slow)
        return out + release, form

    def _windows(self, rng, prog, k, connected, named):
        """Lines that map two toplevels on two clients before line k, and
        their Tops (indices left unset). Clients the program never names
        come first; the globals are always bound afresh, so nothing the
        program destroys later can take the windows with it."""
        names = set()
        for l in prog.lines:
            names.update(names_defined(l))
        conn = connected(k)
        free = [c for c in CLIENTS if c not in named]
        rng.shuffle(free)
        pick = (free + sorted(conn))[:2]
        if len(pick) < 2:
            return [], []
        out, tops, n = [], [], 0
        for c in pick:
            if c not in conn:
                out.append(Line("connect", [c]))
            while any(x == "tx%d" % n or x.startswith("tx%d_" % n) for x in names):
                n += 1
            b = "tx%d" % n
            n += 1
            wm, comp, shm = b + "_wm", b + "_comp", b + "_shm"
            out += [Line("bind", [c, wm, "xdg_wm_base", "5"]),
                    Line("bind", [c, comp, "wl_compositor", "6"]),
                    Line("bind", [c, shm, "wl_shm", "1"])]
            t = Top(b + "_t", b + "_xs", b, c)
            out += [R("%s.create_surface new:%s" % (comp, b)),
                    R("%s.get_xdg_surface new:%s o:%s" % (wm, t.xs, b)),
                    R("%s.get_toplevel new:%s" % (t.xs, t.t)),
                    R('%s.set_app_id s:"wlfz.%s"' % (t.t, b)),
                    R("%s.commit" % b),
                    Line("roundtrip", [c])]
            out += self._ack(t)
            out += [R("%s.create_pool new:%s_pool h:shm:120000 i:120000" % (shm, b)),
                    R("%s_pool.create_buffer new:%s_buf i:0 i:200 i:150 i:800 u:1" % (b, b)),
                    R("%s.attach o:%s_buf i:0 i:0" % (b, b)),
                    R("%s.commit" % b)]
            # the tile it gets: ack it before the next window maps
            out += [Line("roundtrip", [c])] + self._ack(t) + self._commit(t)
            tops.append(t)
        # and the re-tile the second one caused, as a responsive client does
        for t in tops:
            out += [Line("roundtrip", [t.client])] + self._ack(t) + self._commit(t)
        return out, tops

    # -- entry point ----------------------------------------------------------

    def mutate(self, prog, rng, ctl_ok=None):
        """Insert one snippet: around a mapped toplevel of the program, or
        around two new ones. Returns the form, or None."""
        tops, connected, named = scan(prog)
        ops = [i for i, l in enumerate(prog.lines) if l.is_op]
        cands = []
        for t in tops:
            ks = [i for i in ops if t.live_at(i)] + ([len(prog.lines)] if t.end is None and
                                                     t.mapped is not None else [])
            if ks:
                cands.append((t, ks))
        wait_ok = total_wait(prog) + self.timeout_ms + 30 <= self.wait_budget
        if cands and rng.random() < 0.85:
            slow, ks = rng.choice(cands)
            k = rng.choice(ks)
            others = [t for t in tops if t is not slow and t.live_at(k)]
            setup = []
        else:
            k = rng.choice(ops) + 1 if ops else len(prog.lines)
            setup, new = self._windows(rng, prog, k, connected, named)
            if not new:
                return None
            slow, others = new[0], new[1:]
            if rng.random() < 0.5:
                slow, others = new[1], new[:1]
        lines, form = self.snippet(rng, slow, others, ctl_ok, wait_ok, k)
        if form == "never":
            # a hung client: drop its later acks
            for i in range(len(prog.lines) - 1, k - 1, -1):
                l = prog.lines[i]
                if l.kind == "req" and l.fields and l.fields[0] == slow.xs + ".ack_configure":
                    del prog.lines[i]
        prog.lines[k:k] = setup + lines
        # the snippet acks with $ev! (once per configure); a plain $ev ack of
        # the same toplevels elsewhere would ack a serial twice, a protocol
        # error, so they become $ev! too (a stale one is then skipped)
        acked = {l.fields[0].split(".")[0] for l in lines
                 if l.kind == "req" and l.fields[0].endswith(".ack_configure")}
        for l in prog.lines:
            if l.kind == "req" and len(l.fields) > 1 and l.fields[0].endswith(".ack_configure"):
                xs = l.fields[0].split(".")[0]
                if xs in acked and l.fields[1] == "u:$ev:%s.configure.0" % xs:
                    l.set_field(1, "u:$ev!:%s.configure.0" % xs)
        self.last = (form, slow, k + len(setup), len(lines))
        return form

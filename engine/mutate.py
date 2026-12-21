"""Structure-aware mutators for .wlfz programs, driven by protocols.json.

Public API:
    M = Mutator(model, ctl=Ctl(...) or None, corpus=[Program,...])
    child = M.mutate(parent_program)          # one random mutation
    prog  = M.generate()                       # from-scratch generator

Mutators are weighted so that valid-but-unusual lifecycle/state sequences
are most likely and pure garbage least.
"""
from __future__ import annotations

import random
import re

import model as M
from wlfz import (Line, Program, quote, unquote, names_used, names_defined,
                  rename_line, NAME_RE)
from model import (Model, analyze, State, BOUNDARY_INTS, BOUNDARY_UINTS,
                   BOUNDARY_SIZES, INT_MAX, INT_MIN)

CLIENTS = ["c0", "c1", "c2", "c3"]

# A few generically useful fd tokens.
FD_TOKENS = ["h:shm:4096", "h:shm:0", "h:shm:65536", "h:shm_ro:4096",
             "h:keymap", "h:devnull", "h:pipe_r", "h:pipe_w", "h:listen_sock"]
# Linux udmabuf DMA-BUF fd tokens: only enabled when dmabuf=True so pixman
# campaigns and environments without /dev/udmabuf never emit them.
UDMABUF_FD_TOKENS = ["h:udmabuf:4096", "h:udmabuf:65536"]
# DRM syncobj fd tokens: only enabled when syncobj=True and
# wp_linux_drm_syncobj_manager_v1 is advertised.
SYNCOBJ_FD_TOKENS = ["h:syncobj", "h:syncobj:1", "h:syncobj:2", "h:syncobj:4"]
# fd args whose name says what the compositor accepts: a listening socket
# (wp_security_context_manager_v1.create_listener) and a pipe read end it
# polls for hangup
FD_BY_NAME = {"listen_fd": "h:listen_sock", "close_fd": "h:pipe_r"}

RAW_GARBAGE = ["00000000", "ffffffff", "deadbeef", "01000000ffffffff",
               "0000000008000000", "41414141", "", "00", "ff" * 16]

# Plausible DRM fourcc formats (drm_fourcc.h), modifiers, and CIE 1931 /
# luminance values for GPU protocol requests (realistic hardware values only).
DRM_FORMATS = (
    0x34325241,  # ARGB8888
    0x34325258,  # XRGB8888
    0x34324241,  # ABGR8888
    0x34324258,  # XBGR8888
    0x36314752,  # RGB565
    0x30335241,  # ARGB2101010
    0x30335258,  # XRGB2101010
    0x48344241,  # ABGR16161616F
    0x3231564e,  # NV12
    0x30313050,  # P010
    0x32315559,  # YUV420
)
# (modifier_hi, modifier_lo): DRM_FORMAT_MOD_LINEAR and DRM_FORMAT_MOD_INVALID
DRM_MODIFIERS = ((0, 0), (0x00ffffff, 0xffffffff))
DRM_BAD_MODIFIERS = ((0x02000000, 1), (0x01000000, 1), (0, 1))
DMABUF_DIMS = (16, 64, 128, 256, 320, 640, 1280, 1920)
DMABUF_STRIDES = (64, 256, 512, 1024, 1280, 2560, 5120, 7680)
DMABUF_OFFSETS = (0, 0, 0, 4096, 65536)
DMABUF_MUTATIONS = (
    "plane_gap",
    "offset_stride_limit",
    "modifier",
    "size_mismatch",
    "destroy_committed",
    "swap_shm",
    "viewport_transform",
)
# CIE 1931 xy coords scaled by 1e6 (sRGB/BT.709, Display P3, BT.2020)
COLOR_CIE_COORDS = {
    "r_x": (640000, 680000, 708000),
    "r_y": (330000, 320000, 292000),
    "g_x": (300000, 265000, 170000),
    "g_y": (600000, 690000, 797000),
    "b_x": (150000, 150000, 131000),
    "b_y": (60000, 60000, 46000),
    "w_x": (312700,),
    "w_y": (329000,),
}


def split_commands(cmd):
    """a sway/i3 command list: split at ',' and ';' outside double quotes;
    [] when the quotes are unbalanced."""
    parts, cur, quoted = [], "", False
    for ch in cmd:
        if ch == '"':
            quoted = not quoted
        if ch in ",;" and not quoted:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    return [] if quoted else parts + [cur]


class Ctl:
    """The `ctl` commands the mutator may insert for a target.

    allow      regexes from the target's ctl policy, each matched against the
               whole command (like the client's ^(RE)$); commands matching
               none are never inserted
    samples    fixed commands to draw from
    gen        optional fn(rng) -> command
    gen_ratio  fraction of insertions drawn from gen instead of samples
    weight     mutator weight of m_ctl
    chain_max  commands per command list: above 1, a command may join up to
               chain_max commands with ',' or ';' (sway, i3), each of which
               must match on its own, without the spaces around it
    """

    def __init__(self, allow=(), samples=(), gen=None, gen_ratio=0.0, weight=4,
                 chain_max=1, check=None):
        self.allow = []
        self.bind_allow = []
        for p in allow:
            if p.endswith(" <CMD>"):
                self.bind_allow.append(re.compile(p[:-5]))
            else:
                self.allow.append(re.compile(p))
        self.chain_max = chain_max
        self.check = check
        self.samples = list(samples)
        self.gen = gen
        self.gen_ratio = gen_ratio if gen else 0.0
        self.weight = weight


class Mutator:
    def __init__(self, model: Model, ctl: Ctl | None = None,
                 corpus: list[Program] | None = None, rng: random.Random | None = None,
                 x11=None, upload=None, txn=None, proto=None, max_wait_ms: int | None = None,
                 dmabuf: bool = False, syncobj: bool = False):
        self.model = model
        self.rng = rng or random.Random()
        self.corpus = corpus or []
        self.ctl = ctl
        self.x11 = x11              # x11gen.X11Gen when the target runs an X server
        self.upload = upload        # bufgen.UploadFailGen (--upload-fail-weight)
        self.txn = txn              # txngen.TxnGen with --txn-weight
        self.proto = proto          # protogen.ProtoGen with --proto-weight
        self.dmabuf = bool(dmabuf)
        self.syncobj = (bool(syncobj)
                        and "wp_linux_drm_syncobj_manager_v1" in self.model.globals)
        self._mut_prog = None
        self._dead_at = None
        self.fd_tokens = (list(FD_TOKENS)
                          + (list(UDMABUF_FD_TOKENS) if self.dmabuf else [])
                          + (list(SYNCOBJ_FD_TOKENS) if self.syncobj else []))
        self.max_wait_ms = self.MAX_WAIT_MS if max_wait_ms is None else max(0, int(max_wait_ms))
        # (weight, method)
        self._weighted = [
            (10, self.m_insert_request),       # valid lifecycle — highest
            (9,  self.m_mutate_arg),           # arg -> boundary/enum
            (8,  self.m_new_object_chain),
            (7,  self.m_surface_lifecycle),    # xdg toplevel + boundary scale + commit
            (7,  self.m_bind_global),
            (6,  self.m_op_duplicate),
            (6,  self.m_op_move),
            (5,  self.m_op_insert_roundtrip),
            (5,  self.m_event_ref),
            (5,  self.m_string_mutate),
            (5,  self.m_splice),
            (4,  self.m_op_delete),
            (4,  self.m_destroy_then_use),
            (ctl.weight if ctl else 0, self.m_ctl),
            (x11.weight if x11 else 0, self.m_x11),
            (upload.weight if upload else 0, self.m_upload_fail),
            (3,  self.m_extra_client),
            (3,  self.m_mid_disconnect),
            (3,  self.m_req_to_rawreq),
            (2,  self.m_bind_bad_version),
            (2,  self.m_rawreq_garbage),
            (1,  self.m_raw_bytes),            # pure garbage — lowest
            (1 if ctl else 0, self.m_time_wait),
            (2,  self.m_invalid_enum),         # deliberate invalid enum/bitfield
            # last, so that weight 0 draws exactly what it drew before
            (txn.weight if txn else 0, self.m_txn),
            (proto.weight if proto else 0, self.m_proto),
            (4 if (self.dmabuf and "zwp_linux_dmabuf_v1" in self.model.globals) else 0,
             self.m_dmabuf_mutate),
            (3, self.m_shm_fd),
        ]

    # -- entry points -------------------------------------------------------

    def mutate(self, prog: Program, rounds: int | None = None) -> Program:
        child = prog.copy()
        died = strip_died_header(child)
        dead_at = self._prune_client_deaths(child, died) if died else {}
        self._mut_prog = child
        self._dead_at = dead_at or None
        try:
            n = rounds if rounds is not None else self.rng.choice([1, 1, 1, 2, 2, 3])
            methods = [m for _, m in self._weighted]
            weights = [w for w, _ in self._weighted]
            for _ in range(n):
                m = self.rng.choices(methods, weights=weights, k=1)[0]
                try:
                    m(child)
                except Exception:
                    pass
            self._enforce_limits(child)
        finally:
            self._mut_prog = None
            self._dead_at = None
        return child

    def _prune_client_deaths(self, prog: Program, died: dict[str, int]) -> dict[int, set[str]]:
        """Prune dead tail ops for every client in `died` and return
        `{id(line): {client}}` marking where each client died so analyze()
        treats it as doomed during subsequent mutation rounds."""
        op_lines = [i for i, l in enumerate(prog.lines) if l.is_op]
        targets = [(c, prog.lines[op_lines[idx]])
                   for c, idx in sorted(died.items()) if 0 <= idx < len(op_lines)]
        dead_at: dict[int, set[str]] = {}
        for client, death_obj in targets:
            death_line = next((i for i, l in enumerate(prog.lines) if l is death_obj), None)
            if death_line is None:
                continue
            mode = "move" if self.rng.random() < 0.2 else "truncate"
            mark = self._prune_one_death(prog, client, death_line, mode=mode)
            if mark is not None:
                dead_at.setdefault(id(mark), set()).add(client)
        return dead_at

    def _prune_one_death(self, prog: Program, client: str, death_line: int,
                         mode: str = "truncate"):
        """Prune one dead client starting at `death_line`. Returns the Line
        object where `client` dies (after any move), or None."""
        cl = op_clients(prog)
        if mode == "move":
            kill_line = None
            for k in range(death_line, -1, -1):
                if cl.get(k) == client:
                    lk = prog.lines[k].kind
                    if lk == "connect":
                        break
                    if lk not in ("roundtrip", "dispatch", "disconnect"):
                        kill_line = k
                        break
            if kill_line is not None:
                defs = set(names_defined(prog.lines[kill_line]))
                used_later = False
                if defs:
                    for k in range(kill_line + 1, len(prog.lines)):
                        if defs & set(names_used(prog.lines[k])):
                            used_later = True
                            break
                tail = self._client_tail(prog, client)
                if not used_later and tail is not None and tail > kill_line + 1:
                    line = prog.lines.pop(kill_line)
                    prog.lines.insert(tail - 1, line)
                    return line
        # truncate: drop ops on `client` after death_line (until any reconnect)
        death_obj = prog.lines[death_line]
        to_del = []
        for k in range(death_line + 1, len(prog.lines)):
            if cl.get(k) != client:
                continue
            if prog.lines[k].kind == "connect":
                break
            to_del.append(k)
        for k in reversed(to_del):
            del prog.lines[k]
        return death_obj

    def _prune_client_death(self, prog: Program, died: dict[str, int], mode: str = "truncate"):
        """Given `{client: op_index}` recorded when the parent ran, either
        truncate dead ops of that client after `op_index`, or move the killing
        op to the client's tail so later ops can actually execute."""
        op_lines = [i for i, l in enumerate(prog.lines) if l.is_op]
        cands = [(c, idx) for c, idx in sorted(died.items()) if 0 <= idx < len(op_lines)]
        if not cands:
            return
        client, op_idx = self.rng.choice(cands)
        self._prune_one_death(prog, client, op_lines[op_idx], mode=mode)

    # -- helpers ------------------------------------------------------------

    def _state(self, prog, upto=None):
        dl = self._dead_at if prog is self._mut_prog else None
        return analyze(prog, self.model, upto, dead_lines=dl)

    def _op_indices(self, prog):
        return [i for i, l in enumerate(prog.lines) if l.is_op]

    # share of picks that go to objects the compositor may have created
    # (cN_IFACE_0): requests on them are otherwise never generated, but
    # they only exist if their event came
    SERVER_OBJ_P = 0.15

    def _rand_live_obj(self, st, iface=None, client=None):
        objs = st.live_objs(client=client, iface=iface)
        srv = st.live_objs(client=client, iface=iface, server=True)
        if srv and (not objs or self.rng.random() < self.SERVER_OBJ_P):
            objs = srv
        return self.rng.choice(objs) if objs else None

    def _insert_at(self, prog, idx, line):
        prog.lines.insert(idx, line)

    def _rand_insert_point(self, prog, after_name=None):
        idxs = self._op_indices(prog)
        if not idxs:
            return len(prog.lines)
        return self.rng.choice(idxs) + 1

    MAX_OPS = 512          # keep programs small so cases + minimize stay cheap
    MAX_WAIT_MS = 600      # cap total sleep so a program can't fake a hang (5s)
    MAX_RELOADS = 1        # cap config reloads per program (each costs ~200 ms)
    RELOAD_WAIT_MS = 200   # charged against MAX_WAIT_MS per reload

    def _enforce_limits(self, prog):
        prune_dangling(prog, self.model)
        # cap `reload` ctl ops at MAX_RELOADS per program
        reloads = 0
        drop_reloads = []
        for i, l in enumerate(prog.lines):
            if l.kind == "ctl" and l.fields:
                try:
                    cmd = unquote(l.fields[0])
                except Exception:
                    cmd = l.fields[0].strip('"')
                if any(p.strip() == "reload" for p in split_commands(cmd)):
                    reloads += 1
                    if reloads > self.MAX_RELOADS:
                        drop_reloads.append(i)
        for i in reversed(drop_reloads):
            del prog.lines[i]
        reloads = min(reloads, self.MAX_RELOADS)
        ops = [i for i, l in enumerate(prog.lines) if l.is_op]
        if len(ops) > self.MAX_OPS:
            for i in reversed(ops[self.MAX_OPS:]):
                del prog.lines[i]
        # clamp total wait time (charging each reload against the wait budget)
        cap = self.max_wait_ms
        total = reloads * self.RELOAD_WAIT_MS
        for l in prog.lines:
            if l.kind == "wait" and l.fields:
                try:
                    v = int(l.fields[0])
                except ValueError:
                    v = 0
                if total + v > cap:
                    l.set_field(0, str(max(0, cap - total)))
                    v = max(0, cap - total)
                total += v

    # -- argument token synthesis ------------------------------------------

    def _arg_token(self, arg, st, client, host_ver=1, pre=None, prog=None,
                   host_iface=None, req_name=None):
        """Produce a type-correct argument token for a request arg spec.

        An object arg is a live object of its interface on `client`; the
        client skips anything else (skip:iface / skip:cross_client) and
        sends nothing. Without one: o:null if the arg allows it; else, when
        `pre` is given and the interface is a global, a bind of it is
        appended to `pre` (for the caller to insert first); else None (no
        valid token: don't emit the request)."""
        t = arg["type"]
        enum = arg.get("enum")
        it = self.model.iface(host_iface) if host_iface else None
        hproto = it.protocol if it else None
        if t == "int":
            if enum:
                allow = (host_iface and req_name and
                         self.model.enum_allowlisted(host_iface, req_name, arg.get("name", ""), host_ver))
                r = self.rng.random()
                if not allow and r < 0.10:
                    bad = self.model.invalid_enum_value(enum, self.rng, host_iface, host_ver,
                                                        hproto, signed=True)
                    if bad is not None:
                        return "i:%d" % bad
                vals = self.model.enum_values(enum, host_iface, host_ver, hproto)
                if vals and r < 0.85:
                    return "i:%d" % self.rng.choice(vals)
            gtok = self._gpu_arg_token(host_iface, arg)
            if gtok is not None:
                return gtok
            return "i:%d" % self.rng.choice(BOUNDARY_INTS)
        if t == "uint":
            if enum:
                allow = (host_iface and req_name and
                         self.model.enum_allowlisted(host_iface, req_name, arg.get("name", ""), host_ver))
                r = self.rng.random()
                if not allow and r < 0.10:
                    bad = self.model.invalid_enum_value(enum, self.rng, host_iface, host_ver,
                                                        hproto, signed=False)
                    if bad is not None:
                        return "u:%d" % (bad & 0xffffffff)
                vals = self.model.enum_values(enum, host_iface, host_ver, hproto)
                if vals and r < 0.85:
                    return "u:%d" % (self.rng.choice(vals) & 0xffffffff)
            gtok = self._gpu_arg_token(host_iface, arg)
            if gtok is not None:
                return gtok
            return "u:%d" % self.rng.choice(BOUNDARY_UINTS)
        if t == "fixed":
            return "f:%s" % self.rng.choice(["0", "1", "1.25", "-1", "256", "-0.5", "100000"])
        if t == "string":
            if arg.get("allow_null") and self.rng.random() < 0.2:
                return "s:null"
            return "s:" + quote(self._rand_string())
        if t == "array":
            if self.rng.random() < 0.3:
                return "a:"
            return "a:" + "".join(self.rng.choice("0123456789abcdef")
                                  for _ in range(self.rng.choice([2, 8, 16, 64])))
        if t == "fd":
            if (self.syncobj and host_iface == "wp_linux_drm_syncobj_manager_v1"
                    and self.rng.random() < 0.85):
                return self.rng.choice(SYNCOBJ_FD_TOKENS)
            tok = FD_BY_NAME.get(arg.get("name"))
            if tok and self.rng.random() < 0.8:
                return tok
            return self.rng.choice(self.fd_tokens)
        if t == "object":
            tgt = arg.get("interface")
            o = self._rand_live_obj(st, iface=tgt, client=client)
            if o:
                return "o:" + o.name
            if arg.get("allow_null"):
                return "o:null"
            if pre is not None and prog is not None and tgt in self.model.globals:
                nm = self._fresh_name(prog, base=tgt.split("_")[-1])
                while any(nm in names_defined(l) for l in pre):
                    nm += "x"
                ver = self.rng.randint(1, self.model.globals[tgt])
                pre.append(Line("bind", [client, nm, tgt, str(ver)]))
                st.objs[nm] = M.Obj(nm, client, tgt, ver)
                return "o:" + nm
            return None
        if t == "new_id":
            return None  # handled by caller
        return "i:0"

    def _gpu_arg_token(self, host_iface, arg):
        """Realistic scalar values for dmabuf, syncobj and color-management
        requests (None for other interfaces)."""
        nm = arg.get("name") or ""
        if host_iface == "zwp_linux_buffer_params_v1":
            if nm == "format":
                return "u:%d" % self.rng.choice(DRM_FORMATS)
            if nm == "modifier_hi":
                return "u:%d" % self.rng.choice((0, 0x00ffffff))
            if nm == "modifier_lo":
                return "u:%d" % self.rng.choice((0, 0xffffffff))
            if nm == "plane_idx":
                return "u:%d" % self.rng.choice((0, 0, 0, 1, 2))
            if nm in ("width", "height"):
                return "i:%d" % self.rng.choice(DMABUF_DIMS)
            if nm == "stride":
                return "u:%d" % self.rng.choice(DMABUF_STRIDES)
            if nm == "offset":
                return "u:%d" % self.rng.choice(DMABUF_OFFSETS)
        elif host_iface == "wp_linux_drm_syncobj_surface_v1":
            if nm == "point_hi":
                return "u:%d" % (0 if self.rng.random() < 0.95 else 1)
            if nm == "point_lo":
                return "u:%d" % self.rng.choice((1, 2, 3, 4, 8, 16, 64))
        elif host_iface == "wp_image_description_creator_params_v1":
            if nm in COLOR_CIE_COORDS:
                return "i:%d" % self.rng.choice(COLOR_CIE_COORDS[nm])
            if nm == "min_lum":
                return "u:%d" % self.rng.choice((0, 50, 100, 500, 2000, 5000))
            if nm == "max_lum":
                return "u:%d" % self.rng.choice((80, 100, 200, 400, 600, 1000, 4000))
            if nm == "reference_lum":
                return "u:%d" % self.rng.choice((80, 100, 203, 250))
            if nm == "max_cll":
                return "u:%d" % self.rng.choice((100, 200, 400, 1000, 4000))
            if nm == "max_fall":
                return "u:%d" % self.rng.choice((80, 100, 200, 400, 1000))
        return None

    def _int_near(self, cur, boundaries):
        """Half the time a boundary value, half a small +/- delta from current."""
        if self.rng.random() < 0.5:
            return self.rng.choice(boundaries)
        try:
            v = int(cur)
        except ValueError:
            return self.rng.choice(boundaries)
        return v + self.rng.choice([-2, -1, 1, 2, 7, -7, 16, 256, -256])

    def _rand_string(self):
        pool = ["", "A", "WLFZ", "title", "x" * 256, "éè",
                "%s%n%s", "../../etc", "a\nb",
                "app_id", "role", "\x00mid", "A" * 4096]
        return self.rng.choice(pool)

    def _fresh_name(self, prog, base="o"):
        existing = set()
        for l in prog.lines:
            existing.update(names_defined(l))
        i = 0
        while True:
            nm = "%s%d" % (base, i)
            if nm not in existing:
                return nm
            i += 1

    def _build_request_line(self, host, req, st, prog, pre=None):
        """Construct a `req host.NAME ...` Line for request spec req on host
        obj; None if an object arg has no valid token. Binds the request
        needs (e.g. a wl_seat) go to `pre`, to be inserted before it."""
        fields = ["%s.%s" % (host.name, req["name"])]
        for a in req["args"]:
            if a["type"] == "new_id":
                nm = self._fresh_name(prog)
                iface = a.get("interface")
                if iface:
                    fields.append("new:%s" % nm)
                else:
                    # untyped new_id (bind-style): pick an interface + version
                    gi = self.rng.choice(list(self.model.globals.items())) if self.model.globals else ("wl_output", 1)
                    fields.append("new:%s:%s:%d" % (nm, gi[0], gi[1]))
            else:
                tok = self._arg_token(a, st, host.client, host.version, pre=pre, prog=prog,
                                      host_iface=host.iface, req_name=req["name"])
                if tok is None:
                    return None
                fields.append(tok)
        return Line("req", fields)

    def _insert_request(self, prog, at, host, req, st):
        """Insert host.req (and the binds it needs) at `at`; False if no
        valid request line can be built."""
        pre = []
        line = self._build_request_line(host, req, st, prog, pre=pre)
        if line is None:
            return False
        for off, l in enumerate(pre + [line]):
            prog.lines.insert(at + off, l)
        return True

    # -- the mutators -------------------------------------------------------

    def _pick_insert(self, prog):
        """Choose an insertion index and the liveness state just before it."""
        idxs = self._op_indices(prog)
        at = (self.rng.choice(idxs) + 1) if idxs else len(prog.lines)
        return at, self._state(prog, upto=at)

    def _free_client(self, prog):
        """A client name no op of prog connects, or None."""
        used = {l.fields[0] for l in prog.lines if l.kind == "connect" and l.fields}
        free = [c for c in CLIENTS if c not in used]
        return free[0] if free else None

    def _client_at(self, prog, at, st):
        """(at, client): a usable client at `at`; if there is none, a free
        client connected there (at moves past the connect); (at, None) if
        neither."""
        cs = st.usable_clients()
        if cs:
            return at, self.rng.choice(cs)
        c = self._free_client(prog)
        if c is None:
            return at, None
        prog.lines.insert(at, Line("connect", [c]))
        st.clients.add(c)
        return at + 1, c

    # Ops the compositor kills a connection for (protocol errors) or that
    # end one (disconnect) make every later op on that client a skip. They
    # go where little follows them on their client: at the end of a
    # client's ops, or on a client of their own, and only sometimes
    # anywhere (an error amid a client's ops is still a state to test).
    ERR_TAIL, ERR_OWN = 0.6, 0.3

    def _client_tail(self, prog, client):
        """Index just after the last op on `client` (not counting its final
        disconnect), within its last connection; None if it never
        connects."""
        cl = op_clients(prog)
        last_conn = max((i for i, l in enumerate(prog.lines)
                         if l.kind == "connect" and l.fields and l.fields[0] == client),
                        default=None)
        if last_conn is None:
            return None
        at = last_conn + 1
        for i in range(last_conn + 1, len(prog.lines)):
            l = prog.lines[i]
            if cl.get(i) != client:
                continue
            if l.kind == "disconnect":
                break
            at = i + 1
        return at

    def _error_site(self, prog, own=True):
        """(at, client, st) for an op that may kill its connection; client
        None if no site was found. own: a fresh client of its own is an
        option (for ops that need no objects)."""
        r = self.rng.random()
        tail = r < self.ERR_TAIL or (not own and r < self.ERR_TAIL + self.ERR_OWN)
        if tail:
            cs = sorted({l.fields[0] for l in prog.lines if l.kind == "connect" and l.fields})
            self.rng.shuffle(cs)
            for c in cs:
                at = self._client_tail(prog, c)
                if at is None:
                    continue
                st = self._state(prog, upto=at)
                if c in st.usable_clients():
                    return at, c, st
        if own and (not tail or r < self.ERR_TAIL + self.ERR_OWN):
            # a client of its own (also when no client's end can take it)
            c = self._free_client(prog)
            if c is not None:
                at, _ = self._pick_insert(prog)
                prog.lines.insert(at, Line("connect", [c]))
                return at + 1, c, self._state(prog, upto=at + 1)
        at, st = self._pick_insert(prog)
        if not own:
            cs = st.usable_clients()
            return at, (self.rng.choice(cs) if cs else None), st
        at, c = self._client_at(prog, at, st)
        return at, c, st

    def _live_reqs(self, host, exclude_destructor=True):
        it = self.model.iface(host.iface) if host.iface else None
        if not it or not it.requests:
            return []
        reqs = [r for r in it.requests if r.get("since", 1) <= host.version]
        if exclude_destructor:
            nd = [r for r in reqs if r.get("type") != "destructor"]
            reqs = nd or reqs
        return reqs

    def m_insert_request(self, prog):
        if self.rng.random() < self.SERVER_OBJ_P and self._insert_server_request(prog):
            return
        at, st = self._pick_insert(prog)
        host = self._rand_live_obj(st)
        if host is None:
            return self.m_bind_global(prog)
        reqs = self._live_reqs(host)
        if not reqs:
            return self.m_bind_global(prog)
        req = self.rng.choice(reqs)
        self._insert_request(prog, at, host, req, st)

    def _insert_server_request(self, prog):
        """A request on an object the compositor may have created, at the
        end of its client's ops (they appear only after a roundtrip, so a
        random insertion point rarely has one)."""
        srv = self._state(prog).live_objs(server=True)
        if not srv:
            return False
        host = self.rng.choice(srv)
        at = self._client_tail(prog, host.client)
        if at is None:
            return False
        st = self._state(prog, upto=at)
        reqs = self._live_reqs(host, exclude_destructor=self.rng.random() < 0.7)
        if host.name not in st.objs or not reqs:
            return False
        self._insert_request(prog, at, host, self.rng.choice(reqs), st)
        return True

    def m_mutate_arg(self, prog):
        reqs = [(i, l) for i, l in enumerate(prog.lines)
                if (l.kind in ("req", "rawreq") and len(l.fields) > 1)
                or (l.kind == "syncobj_signal" and len(l.fields) == 2)
                or (l.kind in ("fd_trunc", "fd_grow") and len(l.fields) >= 2)
                or (l.kind == "fd_write" and len(l.fields) >= 3)]
        if not reqs:
            return
        i, line = self.rng.choice(reqs)
        if line.kind == "syncobj_signal":
            pt = self.rng.choice([0, 1, 2, 3, 4, 8, 16, (1 << 32) + 1])
            line.set_field(1, str(pt))
            return
        if line.kind in ("fd_trunc", "fd_grow"):
            sz = self.rng.choice([0, 1, 16, 100, 1536, 3072, 4096, 8192, 65536, 131072])
            line.set_field(1, str(sz))
            if line.kind == "fd_grow" and len(line.fields) >= 3:
                line.set_field(2, self.rng.choice(["00", "40", "44", "80", "cc", "ff"]))
            return
        if line.kind == "fd_write":
            off = self.rng.choice([0, 0, 16, 36, 64, 4096])
            line.set_field(1, str(off))
            if len(line.fields) == 3 and line.fields[2].startswith("a:"):
                line.set_field(2, "a:" + self.rng.choice(
                    ["00000000", "deadbeef", "61637370", "ffffffff", "786b625f"]))
            elif len(line.fields) >= 4:
                ln = self.rng.choice([1, 16, 64, 1024, 4096])
                line.set_field(2, str(ln))
                line.set_field(3, self.rng.choice(["00", "41", "80", "aa", "cc", "ff"]))
            return
        # field 0 is NAME.request / NAME; for rawreq field 1 is the bare opcode.
        start = 2 if line.kind == "rawreq" else 1
        # only mutate plain scalar args, never new_id / fd placeholders
        cand = [ai for ai in range(start, len(line.fields))
                if line.fields[ai].split(":", 1)[0] in ("i", "u", "f", "s", "a", "o")]
        # rawreq: occasionally fuzz the bare opcode itself
        if line.kind == "rawreq" and self.rng.random() < 0.3:
            # the client parses opcodes 0..65535 only (larger: parse error,
            # nothing runs)
            line.set_field(1, str(self.rng.choice([0, 1, 2, 7, 255, 256, 65535])))
            return
        if not cand:
            return
        ai = self.rng.choice(cand)
        tok = line.fields[ai]
        k = tok.split(":", 1)[0]
        if k in ("i", "u"):
            # If this arg has a protocol enum, mutate between valid and deliberate
            # invalid enum values (just-out-of-range, random u32, unknown bits).
            if line.kind == "req" and "." in line.fields[0]:
                st = self._state(prog, upto=i)
                obj_nm, req_nm = line.fields[0].split(".", 1)
                host = st.objs.get(obj_nm)
                it = self.model.iface(host.iface) if host and host.iface else None
                r = it.req_by_name.get(req_nm) if it else None
                if r and ai - 1 < len(r["args"]) and r["args"][ai - 1].get("enum"):
                    spec = r["args"][ai - 1]
                    en = spec["enum"]
                    signed = (k == "i")
                    allow = self.model.enum_allowlisted(host.iface, req_nm, spec["name"], host.version)
                    if not allow and self.rng.random() < 0.5:
                        bad = self.model.invalid_enum_value(en, self.rng, host.iface,
                                                            host.version, it.protocol, signed=signed)
                        if bad is not None:
                            line.set_field(ai, ("%s:%d" % (k, bad if signed else (bad & 0xffffffff))))
                            return
                    vals = self.model.enum_values(en, host.iface, host.version, it.protocol)
                    if vals:
                        v = self.rng.choice(vals)
                        line.set_field(ai, "%s:%d" % (k, v if signed else (v & 0xffffffff)))
                        return
            if k == "i":
                line.set_field(ai, "i:%d" % self._int_near(tok[2:], BOUNDARY_INTS))
            else:
                line.set_field(ai, "u:%d" % max(0, self._int_near(tok[2:], BOUNDARY_UINTS)))
        elif k == "f":
            line.set_field(ai, "f:%s" % self.rng.choice(["7", "0", "-1", "100000", "1.5"]))
        elif k == "s":
            line.set_field(ai, "s:" + quote(self._rand_string()))
        elif k == "a":
            line.set_field(ai, "a:" + "".join(self.rng.choice("0123456789abcdef")
                                              for _ in range(self.rng.choice([0, 4, 32]))))
        elif k == "o":
            # another live object the arg accepts: same client, and for a
            # req the arg's interface (anything else is a client skip)
            st = self._state(prog, upto=i)
            host = st.objs.get(line.fields[0].split(".", 1)[0]) \
                if "#" not in line.fields[0] else None
            client = host.client if host else (line.fields[0].split("#", 1)[0]
                                               if "#" in line.fields[0] else None)
            spec = None
            if line.kind == "req" and host and host.iface:
                it = self.model.iface(host.iface)
                r = it.req_by_name.get(line.fields[0].split(".", 1)[1]) if it else None
                if r and ai - 1 < len(r["args"]):
                    spec = r["args"][ai - 1]
            if line.kind == "req" and spec is None:
                return
            iface = spec.get("interface") if spec else None
            o = self._rand_live_obj(st, iface=iface, client=client)
            if o:
                line.set_field(ai, "o:" + o.name)
            elif line.kind == "rawreq" or (spec and spec.get("allow_null")):
                line.set_field(ai, "o:null")
        else:
            line.set_field(ai, "i:%d" % self.rng.choice(BOUNDARY_INTS))

    def m_new_object_chain(self, prog):
        at, st = self._pick_insert(prog)
        host = self._rand_live_obj(st)
        if host is None:
            return self.m_bind_global(prog)
        news = [(r, ai, tgt) for (r, ai, tgt) in self.model.new_id_requests(host.iface or "")
                if r.get("since", 1) <= host.version]
        if not news:
            return self.m_insert_request(prog)
        req, ai, tgt = self.rng.choice(news)
        self._insert_request(prog, at, host, req, st)

    def m_surface_lifecycle(self, prog):
        """Insert a valid-but-unusual surface lifecycle: create an xdg_toplevel
        and commit it after a wl_surface.set_buffer_scale (2, 7, 256,
        INT_MAX...). This exercises surface/xdg commit state-machine edges on
        unusual scales. Needs wl_compositor + xdg_wm_base live on some client.
        A scale the protocol forbids (0, -1: invalid_scale ends the client)
        is rare and goes at the end of the program."""
        g = self.model.globals
        if "wl_compositor" not in g or "xdg_wm_base" not in g:
            return self.m_insert_request(prog)
        bad = self.rng.random() < 0.1
        if bad:
            at = len(prog.lines)
            st = self._state(prog)
        else:
            at, st = self._pick_insert(prog)
        comp = self._rand_live_obj(st, iface="wl_compositor")
        wm = self._rand_live_obj(st, iface="xdg_wm_base", client=comp.client if comp else None)
        if comp or wm:
            client = (comp or wm).client
        else:
            at, client = self._client_at(prog, at, st)
            if client is None:
                return
        lines = []
        if comp is None:
            comp_n = self._fresh_name(prog, "comp")
            lines.append(Line("bind", [client, comp_n, "wl_compositor", str(g["wl_compositor"])]))
        else:
            comp_n = comp.name
        if wm is None:
            wm_n = self._fresh_name(prog, "wm")
            lines.append(Line("bind", [client, wm_n, "xdg_wm_base", str(g["xdg_wm_base"])]))
        else:
            wm_n = wm.name
        s = self._fresh_name(prog, "surf")
        xs = self._fresh_name(prog, "xs")
        tl = self._fresh_name(prog, "tl")
        scale = self.rng.choice([0, -1] if bad else [1, 2, 3, 7, 7, 256, INT_MAX])
        lines += [
            Line("req", ["%s.create_surface" % comp_n, "new:%s" % s]),
            Line("req", ["%s.get_xdg_surface" % wm_n, "new:%s" % xs, "o:%s" % s]),
            Line("req", ["%s.get_toplevel" % xs, "new:%s" % tl]),
            Line("req", ["%s.commit" % s]),
            Line("roundtrip", [client]),
            Line("req", ["%s.set_buffer_scale" % s, "i:%d" % scale]),
            Line("req", ["%s.commit" % s]),
            Line("roundtrip", [client]),
        ]
        for off, l in enumerate(lines):
            prog.lines.insert(at + off, l)

    def m_bind_global(self, prog):
        if not self.model.globals:
            return
        at, st = self._pick_insert(prog)
        at, client = self._client_at(prog, at, st)
        if client is None:
            return
        iface, maxver = self.rng.choice(list(self.model.globals.items()))
        ver = self.rng.randint(1, maxver)
        nm = self._fresh_name(prog, base=iface.split("_")[-1])
        self._insert_at(prog, at, Line("bind", [client, nm, iface, str(ver)]))

    def m_op_duplicate(self, prog):
        idxs = self._op_indices(prog)
        if not idxs:
            return
        i = self.rng.choice(idxs)
        prog.lines.insert(i + 1, prog.lines[i].copy())

    def m_op_delete(self, prog):
        """Delete one op; ops that then reference a name nobody defines, or
        a client that is not connected, are removed by prune_dangling()
        (they would only be client skips)."""
        idxs = self._op_indices(prog)
        if len(idxs) <= 1:
            return
        del prog.lines[self.rng.choice(idxs)]

    def m_op_move(self, prog):
        """Move one op, but only within the window where it stays valid: after
        the last definition of every name it uses, before the first use of
        any name it defines (an unconstrained move mostly produced ops the
        client skips as unknown_name), and inside its client's connection:
        after its connect, before its disconnect; a connect stays before the
        client's ops, a disconnect (or an op that ends the connection) after
        them, and no op moves past one that ends its connection."""
        idxs = self._op_indices(prog)
        if len(idxs) < 2:
            return
        i = self.rng.choice(idxs)
        cl_all = op_clients(prog)
        c = cl_all.get(i)
        line = prog.lines.pop(i)
        cl = {(k if k < i else k - 1): v for k, v in cl_all.items() if k != i}
        uses = set(names_used_strict(line))
        defs = set(names_defined(line))
        kind = line.kind
        lo, hi = 0, len(prog.lines)
        for k, l in enumerate(prog.lines):
            if not l.is_op:
                continue
            if k < i:
                if uses and uses & set(names_defined(l)):
                    lo = k + 1
                if c and cl.get(k) == c:
                    # a connect, disconnect or connection-killing op stays
                    # after the client's earlier ops; any other op after
                    # its connect
                    if kind in ENDING_OPS or l.kind == "connect":
                        lo = k + 1
            else:
                if defs and defs & set(names_used(l)):
                    hi = min(hi, k)
                if c and cl.get(k) == c:
                    # ... and before the client's next connect; any other op
                    # before the next op that ends the connection
                    if kind == "connect" or l.kind == "connect" or \
                            (kind != "disconnect" and l.kind in ENDING_OPS):
                        hi = min(hi, k)
        if hi < lo:
            lo = hi = i
        prog.lines.insert(self.rng.randint(lo, hi), line)

    def m_x11(self, prog):
        """X11 client behaviour: windows, properties, client messages
        (engine/x11gen.py)."""
        if self.x11:
            self.x11.mutate(prog, self.rng)

    def m_upload_fail(self, prog):
        """Client buffers that wl_shm accepts but the renderer can't upload,
        alternated with good ones (engine/bufgen.py)."""
        if self.upload:
            self.upload.mutate(prog, self.rng, self)

    def m_txn(self, prog):
        """A toplevel whose client is slow to ack its configures while the
        tree changes (engine/txngen.py)."""
        if self.txn:
            self.txn.mutate(prog, self.rng, self._ctl_ok if self.ctl else None)

    def m_proto(self, prog):
        """A multi-step protocol flow: sandboxed clients, drag and drop,
        tablet cursors, screencopy, selections across Xwayland
        (engine/protogen.py)."""
        if self.proto:
            self.proto.mutate(prog, self.rng, self)

    def m_dmabuf_mutate(self, prog, kind=None):
        """Second-stage targeted mutation on a program that already creates
        and attaches a DMA-BUF: change exactly one attribute or lifecycle
        step (plane index gap, offset/stride limit, modifier, size mismatch,
        destroy buffer/params while committed, dmabuf<->shm swap, or
        viewport/transform)."""
        if not (self.dmabuf and "zwp_linux_dmabuf_v1" in self.model.globals):
            return
        st_full = self._state(prog)
        # Collect params with .add and .create/.create_immed ops, plus any
        # created wl_buffer and its wl_surface.attach site.
        adds, creates, bufs = {}, {}, {}
        for i, l in enumerate(prog.lines):
            if l.kind == "req" and l.fields and "." in l.fields[0]:
                obj, _, meth = l.fields[0].partition(".")
                if meth == "add" and len(l.fields) == 7:
                    o = st_full.objs.get(obj)
                    if o and o.iface == "zwp_linux_buffer_params_v1":
                        adds.setdefault(obj, []).append((i, l))
                elif meth in ("create", "create_immed") and len(l.fields) >= 5:
                    o = st_full.objs.get(obj)
                    if o and o.iface == "zwp_linux_buffer_params_v1":
                        creates[obj] = (i, l, meth)
                        if meth == "create_immed" and l.fields[1].startswith("new:"):
                            bufs[obj] = l.fields[1][4:]
            elif l.kind == "name" and len(l.fields) == 2 and l.fields[1].startswith("o:$ev:"):
                ev = l.fields[1][6:]
                if ev.endswith(".created.0"):
                    bp = ev[:-len(".created.0")]
                    if bp in adds or bp in creates:
                        bufs[bp] = l.fields[0]
        cands = [bp for bp in adds if bp in creates]
        if not cands:
            return self.m_insert_request(prog)
        bp = self.rng.choice(cands)
        bp_adds = adds[bp]
        cr_i, cr_line, cr_meth = creates[bp]
        buf_nm = bufs.get(bp)
        # Find the first attach + commit of buf_nm on a surface, if present.
        attach_info = None
        if buf_nm:
            for i, l in enumerate(prog.lines):
                if l.kind == "req" and len(l.fields) >= 2 and l.fields[0].endswith(".attach"):
                    if l.fields[1] == "o:" + buf_nm:
                        surf = l.fields[0].rsplit(".", 1)[0]
                        commit_i = None
                        for j in range(i + 1, len(prog.lines)):
                            lj = prog.lines[j]
                            if lj.kind == "req" and lj.fields and lj.fields[0] == surf + ".commit":
                                commit_i = j
                                break
                        attach_info = (i, surf, commit_i)
                        break

        avail = ["plane_gap", "offset_stride_limit", "modifier", "size_mismatch"]
        if attach_info is not None:
            avail += ["destroy_committed", "swap_shm", "viewport_transform"]
        mut = kind if kind in DMABUF_MUTATIONS else self.rng.choice(avail)
        if mut in ("destroy_committed", "swap_shm", "viewport_transform") and attach_info is None:
            mut = self.rng.choice(["plane_gap", "offset_stride_limit", "modifier", "size_mismatch"])

        if mut == "plane_gap":
            ai, al = self.rng.choice(bp_adds)
            sub = self.rng.choice(["set_gap", "dup_plane", "add_gap"])
            if sub == "set_gap":
                al.set_field(2, "u:%d" % self.rng.choice([1, 2, 3, 4]))
            elif sub == "dup_plane":
                dup = al.copy()
                prog.lines.insert(ai + 1, dup)
            else:
                extra = al.copy()
                extra.set_field(2, "u:%d" % self.rng.choice([2, 3]))
                prog.lines.insert(ai + 1, extra)
            return

        if mut == "offset_stride_limit":
            _, al = self.rng.choice(bp_adds)
            sub = self.rng.choice([
                "off_stride_ovf", "stride_zero", "off_big",
                "off_page", "unaligned_stride", "stride_ovf",
            ])
            if sub == "off_stride_ovf":
                al.set_field(3, "u:%d" % 0xfffff000)
                al.set_field(4, "u:%d" % 0x2000)
            elif sub == "stride_zero":
                al.set_field(4, "u:0")
            elif sub == "off_big":
                al.set_field(3, "u:%d" % self.rng.choice([65536, 1048576, 16777216]))
            elif sub == "off_page":
                al.set_field(3, "u:4096")
            elif sub == "unaligned_stride":
                try:
                    cur = int(al.fields[4][2:])
                except ValueError:
                    cur = 256
                al.set_field(4, "u:%d" % max(4, cur + 4))
            else:  # stride_ovf
                al.set_field(4, "u:%d" % 0x10000000)
            return

        if mut == "modifier":
            if len(bp_adds) > 1 and self.rng.random() < 0.35:
                # mismatch modifier on one plane
                _, al = self.rng.choice(bp_adds)
                hi, lo = self.rng.choice(DRM_MODIFIERS + DRM_BAD_MODIFIERS)
                al.set_field(5, "u:%d" % hi)
                al.set_field(6, "u:%d" % lo)
            else:
                cur = (int(bp_adds[0][1].fields[5][2:]), int(bp_adds[0][1].fields[6][2:]))
                pool = [m for m in DRM_MODIFIERS + DRM_BAD_MODIFIERS if m != cur]
                hi, lo = self.rng.choice(pool)
                for _, al in bp_adds:
                    al.set_field(5, "u:%d" % hi)
                    al.set_field(6, "u:%d" % lo)
            return

        if mut == "size_mismatch":
            # create: [bp.create, i:w, i:h, u:fmt, u:flags]
            # create_immed: [bp.create_immed, new:buf, i:w, i:h, u:fmt, u:flags]
            wi = 2 if cr_meth == "create_immed" else 1
            hi = wi + 1
            try:
                bw, bh = int(cr_line.fields[wi][2:]), int(cr_line.fields[hi][2:])
            except ValueError:
                bw, bh = 128, 128
            sub = self.rng.choice(["tall", "wide", "zero_neg", "half"])
            if sub == "tall":
                cr_line.set_field(hi, "i:%d" % (bh + self.rng.choice([32, 128, 512])))
            elif sub == "wide":
                cr_line.set_field(wi, "i:%d" % (bw * 2))
            elif sub == "zero_neg":
                if self.rng.random() < 0.5:
                    cr_line.set_field(wi, "i:%d" % self.rng.choice([0, -1]))
                else:
                    cr_line.set_field(hi, "i:%d" % self.rng.choice([0, -1]))
            else:
                cr_line.set_field(wi, "i:%d" % max(16, bw // 2))
                cr_line.set_field(hi, "i:%d" % max(16, bh // 2))
            return

        att_i, surf, commit_i = attach_info
        after = (commit_i + 1) if commit_i is not None else (att_i + 1)
        st_at = self._state(prog, upto=after)
        surf_obj = st_at.objs.get(surf)
        client = surf_obj.client if surf_obj else None
        if not client:
            return

        if mut == "destroy_committed":
            if self.rng.random() < 0.35:
                # Move bp.destroy after commit (or insert one if absent)
                bp_dest = [i for i, l in enumerate(prog.lines)
                           if l.kind == "req" and l.fields == [bp + ".destroy"]]
                if bp_dest and bp_dest[0] < after:
                    ln = prog.lines.pop(bp_dest[0])
                    prog.lines.insert(after - 1, ln)
                    return
            # Drop any later buf_nm.destroy so we move destruction right after commit
            for j in range(len(prog.lines) - 1, after - 1, -1):
                if prog.lines[j].kind == "req" and prog.lines[j].fields == [buf_nm + ".destroy"]:
                    del prog.lines[j]
            # Destroy buffer right after commit while committed, then damage+commit
            ins = [
                Line("req", ["%s.destroy" % buf_nm]),
                Line("roundtrip", [client]),
                Line("req", ["%s.damage_buffer" % surf, "i:0", "i:0", "i:64", "i:64"]),
                Line("req", ["%s.commit" % surf]),
                Line("roundtrip", [client]),
            ]
            prog.lines[after:after] = ins
            return

        if mut == "swap_shm":
            pools = st_at.live_objs(client=client, iface="wl_shm_pool")
            ins = []
            if pools:
                pool_nm = pools[0].name
            elif "wl_shm" in self.model.globals:
                shms = st_at.live_objs(client=client, iface="wl_shm")
                if shms:
                    shm_nm = shms[0].name
                else:
                    shm_nm = self._fresh_name(prog, "shm")
                    ins.append(Line("bind", [client, shm_nm, "wl_shm", "1"]))
                pool_nm = self._fresh_name(prog, "pool")
                ins.append(Line("req", ["%s.create_pool" % shm_nm, "new:" + pool_nm,
                                        "h:shm:262144:80", "i:262144"]))
            else:
                return
            sb = self._fresh_name(prog, "dshm")
            ins += [
                Line("req", ["%s.create_buffer" % pool_nm, "new:" + sb,
                             "i:0", "i:64", "i:64", "i:256", "u:1"]),
                Line("req", ["%s.attach" % surf, "o:" + sb, "i:0", "i:0"]),
                Line("req", ["%s.damage_buffer" % surf, "i:0", "i:0", "i:64", "i:64"]),
                Line("req", ["%s.commit" % surf]),
                Line("roundtrip", [client]),
                Line("wait", ["20"]),
                Line("req", ["%s.attach" % surf, "o:" + buf_nm, "i:0", "i:0"]),
                Line("req", ["%s.damage_buffer" % surf, "i:0", "i:0", "i:64", "i:64"]),
                Line("req", ["%s.commit" % surf]),
                Line("roundtrip", [client]),
                Line("req", ["%s.destroy" % sb]),
            ]
            prog.lines[after:after] = ins
            return

        # mut == "viewport_transform"
        tr = self.rng.choice([1, 2, 3, 4, 5, 6, 7])
        ins = [Line("req", ["%s.set_buffer_transform" % surf, "i:%d" % tr])]
        vp = None
        has_live_vp = any(
            l.kind == "req" and len(l.fields) == 3
            and l.fields[0].endswith(".get_viewport")
            and l.fields[2] == "o:" + surf
            and l.fields[1].startswith("new:")
            and st_at.objs.get(l.fields[1][4:]) and st_at.objs[l.fields[1][4:]].alive
            for l in prog.lines[:after])
        if "wp_viewporter" in self.model.globals and not has_live_vp:
            vpms = st_at.live_objs(client=client, iface="wp_viewporter")
            if vpms:
                vpm_nm = vpms[0].name
            else:
                vpm_nm = self._fresh_name(prog, "vpm")
                ins.append(Line("bind", [client, vpm_nm, "wp_viewporter", "1"]))
            vp = self._fresh_name(prog, "dvp")
            dw, dh = self.rng.choice([(64, 64), (160, 120), (256, 192)])
            ins += [
                Line("req", ["%s.get_viewport" % vpm_nm, "new:" + vp, "o:" + surf]),
                Line("req", ["%s.set_destination" % vp, "i:%d" % dw, "i:%d" % dh]),
            ]
        ins += [
            Line("req", ["%s.damage_buffer" % surf, "i:0", "i:0", "i:64", "i:64"]),
            Line("req", ["%s.commit" % surf]),
            Line("roundtrip", [client]),
            Line("wait", ["20"]),
        ]
        if vp:
            ins.append(Line("req", ["%s.destroy" % vp]))
        prog.lines[after:after] = ins

    def m_shm_fd(self, prog, mode=None):
        """Exercise named shared-memory fds (fd_shm / h:$NAME / fd_trunc /
        fd_grow / fd_write / fd_close) across shm pools, keymaps, gamma tables
        and ICC profiles, including shrinking before and after commit."""
        st_full = self._state(prog)
        # Mode A: upgrade an existing shm/keymap/gamma/icc request in place.
        if mode is None or mode == "inplace":
            cands = []
            for i, l in enumerate(prog.lines):
                if l.kind != "req" or not l.fields or "." not in l.fields[0]:
                    continue
                obj, _, meth = l.fields[0].partition(".")
                o = st_full.objs.get(obj)
                if not o or not o.iface:
                    continue
                if o.iface == "wl_shm" and meth == "create_pool" and len(l.fields) == 4:
                    if l.fields[2].startswith(("h:shm:", "h:$")):
                        cands.append(("pool", i, l, o.client))
                elif o.iface == "zwp_virtual_keyboard_v1" and meth == "keymap" and len(l.fields) == 4:
                    if l.fields[2] == "h:keymap" or l.fields[2].startswith("h:$"):
                        cands.append(("keymap", i, l, o.client))
                elif o.iface == "zwlr_gamma_control_v1" and meth == "set_gamma" and len(l.fields) == 2:
                    if l.fields[1].startswith(("h:shm:", "h:$")):
                        cands.append(("gamma", i, l, o.client))
                elif o.iface == "wp_image_description_creator_icc_v1" and meth == "set_icc_file" and len(l.fields) == 4:
                    if l.fields[1].startswith(("h:shm:", "h:$")):
                        cands.append(("icc", i, l, o.client))
            if cands and (mode == "inplace" or self.rng.random() < 0.5):
                kind, idx, line, client = self.rng.choice(cands)
                if kind == "pool":
                    fd_tok = line.fields[2]
                    pool_nm = line.fields[1][4:] if line.fields[1].startswith("new:") else None
                    try:
                        sz = int(line.fields[3][2:])
                    except ValueError:
                        sz = 65536
                    sz = max(4096, min(sz, 16 << 20))
                    if fd_tok.startswith("h:$"):
                        fd_nm = fd_tok[3:]
                    else:
                        fd_nm = self._fresh_name(prog, "mfd")
                        prog.lines.insert(idx, Line("fd_shm", [fd_nm, str(sz), "80"]))
                        idx += 1
                        line.set_field(2, "h:$" + fd_nm)
                    # Find a surface commit using a buffer from this pool, if any.
                    bufs = set()
                    surf_commit = None
                    if pool_nm:
                        for j in range(idx + 1, len(prog.lines)):
                            lj = prog.lines[j]
                            if lj.kind == "req" and lj.fields:
                                if lj.fields[0] == pool_nm + ".create_buffer" and len(lj.fields) >= 2 and lj.fields[1].startswith("new:"):
                                    bufs.add(lj.fields[1][4:])
                                elif lj.fields[0].endswith(".attach") and len(lj.fields) >= 2 and lj.fields[1][2:] in bufs:
                                    s_nm = lj.fields[0].rsplit(".", 1)[0]
                                    for k in range(j + 1, len(prog.lines)):
                                        lk = prog.lines[k]
                                        if lk.kind == "req" and lk.fields and lk.fields[0] == s_nm + ".commit":
                                            surf_commit = (k, s_nm)
                                            break
                                    if surf_commit:
                                        break
                    act = self.rng.choice(["shrink_before", "shrink_after", "grow_resize", "rewrite"])
                    if act == "shrink_before" and surf_commit:
                        ck, s_nm = surf_commit
                        nsz = self.rng.choice([0, 1, 4096, max(0, sz // 2)])
                        prog.lines.insert(ck, Line("fd_trunc", [fd_nm, str(nsz)]))
                        ins_after = [Line("roundtrip", [client]), Line("wait", ["25"]),
                                     Line("roundtrip", [client])]
                        if self.rng.random() < 0.7:
                            ins_after.append(Line("fd_close", [fd_nm]))
                        prog.lines[ck + 2:ck + 2] = ins_after
                    elif act == "shrink_after" and surf_commit:
                        ck, s_nm = surf_commit
                        nsz = self.rng.choice([0, 4096])
                        ins = [Line("fd_trunc", [fd_nm, str(nsz)]),
                               Line("wait", ["25"]),
                               Line("req", ["%s.damage_buffer" % s_nm, "i:0", "i:0", "i:64", "i:64"]),
                               Line("req", ["%s.commit" % s_nm]),
                               Line("roundtrip", [client])]
                        if self.rng.random() < 0.7:
                            ins.append(Line("fd_close", [fd_nm]))
                        prog.lines[ck + 1:ck + 1] = ins
                    elif act == "grow_resize" and pool_nm and sz <= (8 << 20):
                        nsz = min(16 << 20, sz + self.rng.choice([4096, 65536]))
                        if self.rng.random() < 0.65:
                            ins = [Line("fd_grow", [fd_nm, str(nsz), "44"]),
                                   Line("req", ["%s.resize" % pool_nm, "i:%d" % nsz])]
                        else:
                            # resize pool larger than backing file, then shrink
                            ins = [Line("req", ["%s.resize" % pool_nm, "i:%d" % nsz]),
                                   Line("fd_trunc", [fd_nm, "4096"])]
                        if self.rng.random() < 0.6:
                            ins.append(Line("fd_close", [fd_nm]))
                        prog.lines[idx + 1:idx + 1] = ins
                    else:
                        at_ins = (surf_commit[0] + 1) if surf_commit else (idx + 1)
                        wlen = min(4096, sz)
                        ins = [Line("fd_write", [fd_nm, "0", str(wlen), self.rng.choice(["44", "cc", "ff"])])]
                        if self.rng.random() < 0.5:
                            ins.append(Line("fd_trunc", [fd_nm, str(self.rng.choice([0, 4096]))]))
                        if surf_commit:
                            s_nm = surf_commit[1]
                            ins += [Line("req", ["%s.damage_buffer" % s_nm, "i:0", "i:0", "i:64", "i:64"]),
                                    Line("req", ["%s.commit" % s_nm]),
                                    Line("wait", ["25"])]
                        if self.rng.random() < 0.7:
                            ins.append(Line("fd_close", [fd_nm]))
                        prog.lines[at_ins:at_ins] = ins
                    return
                if kind == "keymap":
                    fd_tok = line.fields[2]
                    if fd_tok.startswith("h:$"):
                        fd_nm = fd_tok[3:]
                    else:
                        fd_nm = self._fresh_name(prog, "kmfd")
                        prog.lines.insert(idx, Line("fd_shm", [fd_nm, "keymap"]))
                        idx += 1
                        line.set_field(2, "h:$" + fd_nm)
                    act = self.rng.choice(["trunc_before", "rewrite_before", "trunc_after"])
                    if act == "trunc_before":
                        prog.lines.insert(idx, Line("fd_trunc", [fd_nm, str(self.rng.choice([0, 16, 256]))]))
                    elif act == "rewrite_before":
                        prog.lines.insert(idx, Line("fd_write", [fd_nm, "0", "64", "41"]))
                    else:
                        prog.lines[idx + 1:idx + 1] = [
                            Line("fd_trunc", [fd_nm, str(self.rng.choice([0, 16]))]),
                            Line("fd_close", [fd_nm]),
                        ]
                    return
                # gamma or icc in-place
                fd_tok = line.fields[1]
                if fd_tok.startswith("h:$"):
                    fd_nm = fd_tok[3:]
                else:
                    fd_nm = self._fresh_name(prog, "gfd" if kind == "gamma" else "ifd")
                    sz0 = 3072 if kind == "gamma" else 4096
                    prog.lines.insert(idx, Line("fd_shm", [fd_nm, str(sz0), "80"]))
                    idx += 1
                    line.set_field(1, "h:$" + fd_nm)
                act = self.rng.choice(["trunc", "grow", "write"])
                if act == "trunc":
                    prog.lines.insert(idx, Line("fd_trunc", [fd_nm, str(self.rng.choice([0, 64, 100]))]))
                elif act == "grow":
                    prog.lines.insert(idx, Line("fd_grow", [fd_nm, "8192", "44"]))
                else:
                    prog.lines.insert(idx, Line("fd_write", [fd_nm, "0", "64", "cc"]))
                prog.lines.insert(idx + 2, Line("fd_close", [fd_nm]))
                return

        # Mode B: insert a self-contained named-shm-fd flow.
        gl = self.model.globals
        avail = []
        if all(g in gl for g in ("wl_compositor", "xdg_wm_base", "wl_shm")):
            avail.append(("shm_pool", 5))
        if all(g in gl for g in ("zwp_virtual_keyboard_manager_v1", "wl_seat")):
            avail.append(("keymap", 2))
        if all(g in gl for g in ("zwlr_gamma_control_manager_v1", "wl_output")):
            avail.append(("gamma", 2))
        if "wp_color_manager_v1" in gl:
            avail.append(("icc", 1))
        if not avail:
            return
        if mode in ("shm_pool", "keymap", "gamma", "icc") and any(k == mode for k, _ in avail):
            target = mode
        else:
            target = self.rng.choices([k for k, _ in avail], weights=[w for _, w in avail], k=1)[0]

        at, st = self._pick_insert(prog)
        taken = {l.fields[0] for l in prog.lines if l.kind == "connect" and l.fields}
        free = [c for c in CLIENTS if c not in st.clients and c not in taken]
        if free and (not st.usable_clients() or target in ("keymap", "icc") or self.rng.random() < 0.5):
            client, new_cl = free[0], True
        elif st.usable_clients():
            client, new_cl = self.rng.choice(st.usable_clients()), False
        else:
            return
        ins = []
        if new_cl:
            ins.append(Line("connect", [client]))

        if target == "shm_pool":
            comp = self._fresh_name(prog, "scomp")
            wm = self._fresh_name(prog, "swm")
            shm = self._fresh_name(prog, "sshm")
            mfd = self._fresh_name(prog, "mfd")
            pool = self._fresh_name(prog, "mpool")
            buf = self._fresh_name(prog, "mbuf")
            surf = self._fresh_name(prog, "msurf")
            xs = self._fresh_name(prog, "mxs")
            tl = self._fresh_name(prog, "mtl")
            sub = self.rng.choice(
                ["shrink_before", "shrink_after", "grow_resize", "rewrite_shrink"]
                + (["screencopy_shrunk"] if all(g in gl for g in ("zwlr_screencopy_manager_v1", "wl_output")) else []))
            if sub == "screencopy_shrunk":
                out = self._fresh_name(prog, "mout")
                scm = self._fresh_name(prog, "mscm")
                fr = self._fresh_name(prog, "mfr")
                ins += [
                    Line("bind", [client, out, "wl_output", str(min(4, gl["wl_output"]))]),
                    Line("bind", [client, scm, "zwlr_screencopy_manager_v1",
                                  str(min(3, gl["zwlr_screencopy_manager_v1"]))]),
                    Line("bind", [client, shm, "wl_shm", str(min(2, gl["wl_shm"]))]),
                    Line("req", ["%s.capture_output" % scm, "new:" + fr, "i:1", "o:" + out]),
                    Line("roundtrip", [client]),
                    Line("fd_shm", [mfd, "4096000", "00"]),
                    Line("req", ["%s.create_pool" % shm, "new:" + pool, "h:$" + mfd, "i:4096000"]),
                    Line("req", ["%s.create_buffer" % pool, "new:" + buf, "i:0",
                                 "i:$ev!:%s.buffer.1" % fr, "i:$ev:%s.buffer.2" % fr,
                                 "i:$ev:%s.buffer.3" % fr, "u:$ev:%s.buffer.0" % fr]),
                    Line("fd_trunc", [mfd, str(self.rng.choice([0, 4096]))]),
                    Line("req", ["%s.copy" % fr, "o:" + buf]),
                    Line("wait", ["30"]),
                    Line("roundtrip", [client]),
                    Line("fd_close", [mfd]),
                ]
            else:
                init_sz = 4096 if sub == "grow_resize" else 65536
                ins += [
                    Line("bind", [client, comp, "wl_compositor", str(min(6, gl["wl_compositor"]))]),
                    Line("bind", [client, wm, "xdg_wm_base", str(min(5, gl["xdg_wm_base"]))]),
                    Line("bind", [client, shm, "wl_shm", str(min(2, gl["wl_shm"]))]),
                    Line("fd_shm", [mfd, str(init_sz), "80"]),
                    Line("req", ["%s.create_pool" % shm, "new:" + pool, "h:$" + mfd, "i:%d" % init_sz]),
                    Line("req", ["%s.create_surface" % comp, "new:" + surf]),
                    Line("req", ["%s.get_xdg_surface" % wm, "new:" + xs, "o:" + surf]),
                    Line("req", ["%s.get_toplevel" % xs, "new:" + tl]),
                    Line("req", ["%s.commit" % surf]),
                    Line("roundtrip", [client]),
                    Line("req", ["%s.ack_configure" % xs, "u:$ev!:%s.configure.0" % xs]),
                ]
                if sub == "grow_resize":
                    if self.rng.random() < 0.65:
                        ins.append(Line("fd_grow", [mfd, "65536", "44"]))
                    ins += [
                        Line("req", ["%s.resize" % pool, "i:65536"]),
                        Line("req", ["%s.create_buffer" % pool, "new:" + buf, "i:0",
                                     "i:128", "i:128", "i:512", "u:1"]),
                        Line("req", ["%s.attach" % surf, "o:" + buf, "i:0", "i:0"]),
                        Line("req", ["%s.damage_buffer" % surf, "i:0", "i:0", "i:128", "i:128"]),
                        Line("req", ["%s.commit" % surf]),
                        Line("wait", ["25"]),
                        Line("roundtrip", [client]),
                        Line("fd_trunc", [mfd, "4096"]),
                        Line("req", ["%s.damage_buffer" % surf, "i:0", "i:0", "i:128", "i:128"]),
                        Line("req", ["%s.commit" % surf]),
                        Line("wait", ["25"]),
                        Line("roundtrip", [client]),
                    ]
                elif sub == "shrink_before":
                    ins += [
                        Line("req", ["%s.create_buffer" % pool, "new:" + buf, "i:0",
                                     "i:128", "i:128", "i:512", "u:1"]),
                        Line("fd_trunc", [mfd, str(self.rng.choice([0, 1, 4096, 16384]))]),
                        Line("req", ["%s.attach" % surf, "o:" + buf, "i:0", "i:0"]),
                        Line("req", ["%s.damage_buffer" % surf, "i:0", "i:0", "i:128", "i:128"]),
                        Line("req", ["%s.commit" % surf]),
                        Line("wait", ["25"]),
                        Line("roundtrip", [client]),
                    ]
                elif sub == "shrink_after":
                    ins += [
                        Line("req", ["%s.create_buffer" % pool, "new:" + buf, "i:0",
                                     "i:128", "i:128", "i:512", "u:1"]),
                        Line("req", ["%s.attach" % surf, "o:" + buf, "i:0", "i:0"]),
                        Line("req", ["%s.damage_buffer" % surf, "i:0", "i:0", "i:128", "i:128"]),
                        Line("req", ["%s.commit" % surf]),
                        Line("fd_trunc", [mfd, str(self.rng.choice([0, 4096]))]),
                        Line("wait", ["25"]),
                        Line("roundtrip", [client]),
                        Line("req", ["%s.damage_buffer" % surf, "i:0", "i:0", "i:128", "i:128"]),
                        Line("req", ["%s.commit" % surf]),
                        Line("wait", ["25"]),
                        Line("roundtrip", [client]),
                    ]
                else:  # rewrite_shrink
                    ins += [
                        Line("req", ["%s.create_buffer" % pool, "new:" + buf, "i:0",
                                     "i:128", "i:128", "i:512", "u:1"]),
                        Line("req", ["%s.attach" % surf, "o:" + buf, "i:0", "i:0"]),
                        Line("req", ["%s.damage_buffer" % surf, "i:0", "i:0", "i:128", "i:128"]),
                        Line("req", ["%s.commit" % surf]),
                        Line("fd_write", [mfd, "0", "4096", self.rng.choice(["44", "cc", "ff"])]),
                        Line("fd_write", [mfd, "0", "a:ff00ff00"]),
                        Line("wait", ["20"]),
                        Line("fd_trunc", [mfd, "0"]),
                        Line("req", ["%s.damage_buffer" % surf, "i:0", "i:0", "i:128", "i:128"]),
                        Line("req", ["%s.commit" % surf]),
                        Line("wait", ["25"]),
                        Line("roundtrip", [client]),
                    ]
                if self.rng.random() < 0.75:
                    ins.append(Line("fd_close", [mfd]))

        elif target == "keymap":
            seat = self._fresh_name(prog, "kseat")
            vkm = self._fresh_name(prog, "kvkm")
            vk = self._fresh_name(prog, "kvk")
            kfd = self._fresh_name(prog, "kmfd")
            ins += [
                Line("bind", [client, seat, "wl_seat", str(min(9, gl["wl_seat"]))]),
                Line("bind", [client, vkm, "zwp_virtual_keyboard_manager_v1", "1"]),
                Line("req", ["%s.create_virtual_keyboard" % vkm, "o:" + seat, "new:" + vk]),
                Line("fd_shm", [kfd, "keymap"]),
                Line("req", ["%s.keymap" % vk, "u:1", "h:$" + kfd, "u:$keymap_size"]),
                Line("roundtrip", [client]),
            ]
            sub = self.rng.choice(["shrink", "rewrite", "grow"])
            if sub == "shrink":
                ins += [
                    Line("fd_trunc", [kfd, str(self.rng.choice([0, 16, 256]))]),
                    Line("req", ["%s.keymap" % vk, "u:1", "h:$" + kfd, "u:$keymap_size"]),
                ]
            elif sub == "rewrite":
                ins += [
                    Line("fd_write", [kfd, "0", "64", "41"]),
                    Line("req", ["%s.keymap" % vk, "u:1", "h:$" + kfd, "u:$keymap_size"]),
                ]
            else:
                ins += [
                    Line("fd_grow", [kfd, "131072", "00"]),
                    Line("req", ["%s.keymap" % vk, "u:1", "h:$" + kfd, "u:131072"]),
                ]
            ins += [Line("roundtrip", [client]), Line("fd_close", [kfd])]

        elif target == "gamma":
            out = self._fresh_name(prog, "gout")
            gcm = self._fresh_name(prog, "ggcm")
            gc = self._fresh_name(prog, "ggc")
            gfd = self._fresh_name(prog, "gfd")
            ins += [
                Line("bind", [client, out, "wl_output", str(min(4, gl["wl_output"]))]),
                Line("bind", [client, gcm, "zwlr_gamma_control_manager_v1", "1"]),
                Line("req", ["%s.get_gamma_control" % gcm, "new:" + gc, "o:" + out]),
                Line("roundtrip", [client]),
                Line("fd_shm", [gfd, "3072", "80"]),
            ]
            sub = self.rng.choice(["shrink_before", "grow_before", "valid_rewrite_shrink"])
            if sub == "shrink_before":
                ins += [
                    Line("fd_trunc", [gfd, str(self.rng.choice([0, 100, 3070]))]),
                    Line("req", ["%s.set_gamma" % gc, "h:$" + gfd]),
                ]
            elif sub == "grow_before":
                ins += [
                    Line("fd_grow", [gfd, "6144", "40"]),
                    Line("req", ["%s.set_gamma" % gc, "h:$" + gfd]),
                ]
            else:
                ins += [
                    Line("req", ["%s.set_gamma" % gc, "h:$" + gfd]),
                    Line("roundtrip", [client]),
                    Line("fd_write", [gfd, "0", "3072", "40"]),
                    Line("req", ["%s.set_gamma" % gc, "h:$" + gfd]),
                    Line("fd_trunc", [gfd, "0"]),
                ]
            ins += [Line("roundtrip", [client]), Line("fd_close", [gfd])]

        else:  # icc
            cm = self._fresh_name(prog, "icm")
            ic = self._fresh_name(prog, "iic")
            desc = self._fresh_name(prog, "idesc")
            ifd = self._fresh_name(prog, "ifd")
            ins += [
                Line("bind", [client, cm, "wp_color_manager_v1",
                              str(min(2, gl["wp_color_manager_v1"]))]),
                Line("fd_shm", [ifd, "4096", "00"]),
                Line("fd_write", [ifd, "0", "a:00001000"]),
                Line("fd_write", [ifd, "36", "a:61637370"]),
                Line("req", ["%s.create_icc_creator" % cm, "new:" + ic]),
                Line("req", ["%s.set_icc_file" % ic, "h:$" + ifd, "u:0", "u:4096"]),
            ]
            sub = self.rng.choice(["shrink_before", "shrink_after", "grow_rewrite"])
            if sub == "shrink_before":
                ins += [
                    Line("fd_trunc", [ifd, str(self.rng.choice([0, 64]))]),
                    Line("req", ["%s.create" % ic, "new:" + desc]),
                ]
            elif sub == "shrink_after":
                ins += [
                    Line("req", ["%s.create" % ic, "new:" + desc]),
                    Line("fd_trunc", [ifd, "0"]),
                ]
            else:
                ins += [
                    Line("fd_grow", [ifd, "8192", "00"]),
                    Line("fd_write", [ifd, "0", "64", "ff"]),
                    Line("req", ["%s.create" % ic, "new:" + desc]),
                ]
            ins += [Line("roundtrip", [client]), Line("fd_close", [ifd])]

        prog.lines[at:at] = ins

    def m_time_wait(self, prog):
        """Insert a short time-dependent sequence (key repeat, urgency timer,
        hide_cursor timer, or bar hidden_state) with a realistic wait."""
        if not self.ctl:
            return
        at, _ = self._pick_insert(prog)
        mode = self.rng.randrange(4)
        seq = []
        if mode == 0:
            # key repeat hold (sway default repeat_delay 200-600 ms)
            k = self.rng.choice(["KEY_LEFTMETA KEY_LEFT", "KEY_LEFTMETA KEY_F",
                                 "KEY_A", "KEY_LEFT", "KEY_LEFTMETA KEY_1"])
            ms = self.rng.choice([250, 350, 500])
            seq = [("ctl", "synth add kbd"), ("ctl", "synth kbd press " + k),
                   ("wait", str(ms)), ("ctl", "synth kbd release " + k)]
        elif mode == 1:
            # urgency hint timeout (force_display_urgency_hint 500 ms)
            seq = [("ctl", "urgent enable"), ("wait", str(self.rng.choice([300, 550])))]
            if self.rng.random() < 0.5:
                seq.append(("ctl", "focus next"))
        elif mode == 2:
            # cursor auto-hide timer (seat hide_cursor 200 ms)
            seq = [("ctl", "seat seat0 hide_cursor 200"),
                   ("ctl", "seat seat0 cursor move 10 10"),
                   ("wait", "250"),
                   ("ctl", "seat seat0 cursor move -10 -10")]
        else:
            # bar hidden_state toggle across a short wait
            seq = [("ctl", "bar mode hide"), ("ctl", "bar hidden_state show"),
                   ("wait", str(self.rng.choice([150, 300]))),
                   ("ctl", "bar hidden_state hide")]
        out = []
        for kind, val in seq:
            if kind == "ctl":
                if not self._ctl_ok(val):
                    continue
                out.append(Line("ctl", [quote(val)]))
            else:
                out.append(Line("wait", [val]))
        if not out:
            return
        prog.lines[at:at] = out

    def m_op_insert_roundtrip(self, prog):
        at, st = self._pick_insert(prog)
        cs = st.usable_clients()
        waits = [0, 1, 5, 20, 100] if self.max_wait_ms >= self.MAX_WAIT_MS else \
            [0, 1, 5, 10, min(40, self.max_wait_ms)]
        ops = [Line("wait", [str(self.rng.choice(waits))])]
        if cs:
            client = self.rng.choice(cs)
            ops += [Line("roundtrip", [client]), Line("dispatch", [client])]
        self._insert_at(prog, at, self.rng.choice(ops))

    def m_event_ref(self, prog):
        """Insert an ack_configure-style request using $serial, or a $ev ref."""
        at, st = self._pick_insert(prog)
        # find xdg_surface-like objects with an ack request taking a serial
        cands = []
        for o in st.live_objs():
            for r in self._live_reqs(o, exclude_destructor=False):
                names = [a["name"] for a in r["args"]]
                if any("serial" in (nm or "") for nm in names):
                    cands.append((o, r))
        if not cands:
            return self.m_op_insert_roundtrip(prog)
        o, r = self.rng.choice(cands)
        it = self.model.iface(o.iface)
        fields = ["%s.%s" % (o.name, r["name"])]
        for a in r["args"]:
            # an int/uint from one of this object's own events (that its
            # version has) of the same type
            evs = [(e["name"], k) for e in it.events if e.get("since", 1) <= o.version
                   for k, ea in enumerate(e["args"]) if ea["type"] == a["type"]] \
                if a["type"] in ("uint", "int") else []
            if a["type"] == "new_id":
                fields.append("new:" + self._fresh_name(prog))
            elif "serial" in (a.get("name") or ""):
                fields.append("u:$serial")
            elif evs and self.rng.random() < 0.5:
                ev, k = self.rng.choice(evs)
                fields.append("%s:$ev:%s.%s.%d" % ("u" if a["type"] == "uint" else "i",
                                                   o.name, ev, k))
            else:
                tok = self._arg_token(a, st, o.client)
                if tok is None:
                    return
                fields.append(tok)
        self._insert_at(prog, at, Line("req", fields))

    def m_string_mutate(self, prog):
        strs = []
        for i, l in enumerate(prog.lines):
            if l.kind in ("req", "rawreq"):
                for ai, t in enumerate(l.fields):
                    if t.startswith('s:"'):
                        strs.append((l, ai, t))
        if not strs:
            return
        l, ai, t = self.rng.choice(strs)
        try:
            cur = unquote(t[2:])
        except Exception:
            cur = ""
        ops = ["dup", "trunc", "grow", "flip", "fmt", "nul"]
        op = self.rng.choice(ops)
        if op == "dup":
            cur = cur + cur
        elif op == "trunc":
            cur = cur[:len(cur) // 2]
        elif op == "grow":
            cur = cur + "A" * self.rng.choice([1, 64, 1024])
        elif op == "flip" and cur:
            p = self.rng.randrange(len(cur))
            cur = cur[:p] + self.rng.choice("AZ09 /%\x01") + cur[p + 1:]
        elif op == "fmt":
            cur = cur + "%s%n%x"
        elif op == "nul":
            cur = cur + "\x00tail"
        l.set_field(ai, "s:" + quote(cur))

    def m_splice(self, prog):
        if not self.corpus:
            return self.m_op_duplicate(prog)
        donor = self.rng.choice(self.corpus)
        d_ops = [l for l in donor.lines if l.is_op and l.kind in ("req", "rawreq", "bind", "bind!")]
        if not d_ops:
            return
        k = self.rng.randint(1, min(4, len(d_ops)))
        start = self.rng.randrange(len(d_ops))
        chunk = d_ops[start:start + k]
        at, st = self._pick_insert(prog)
        dst = self._state(donor)
        # rename donor-defined names to fresh ones (no collisions); rebind
        # names the chunk USES but does not define to a live recipient object
        # of the same interface (same client as the first rebound one); drop
        # ops whose names cannot be bound (they would be unknown_name skips).
        mapping, used_fresh = {}, set()
        client = None
        out = []
        for l in chunk:
            ok = True
            for nm in names_used_strict(l):
                if nm in mapping:
                    continue
                do = dst.objs.get(nm)
                cands = st.live_objs(iface=do.iface if do else None, client=client) \
                    if (do and do.iface) else []
                if not cands:
                    ok = False
                    break
                pick = self.rng.choice(cands)
                mapping[nm] = pick.name
                client = client or pick.client
            if not ok:
                for nm in names_defined(l):
                    mapping.pop(nm, None)
                continue
            for nm in names_defined(l):
                fresh = self._fresh_name(prog, base="sp")
                while fresh in used_fresh:
                    fresh = fresh + "x"
                used_fresh.add(fresh)
                mapping[nm] = fresh
            out.append(l)
        renamed = [rename_line(l, mapping) for l in out]
        # binds keep the donor's client field; move them onto the host client
        if client is None and st.usable_clients():
            client = self.rng.choice(st.usable_clients())
        for l in renamed:
            if l.kind in ("bind", "bind!") and client and l.fields:
                l.set_field(0, client)
        # drop requests the (rebound) host's version doesn't have: the
        # client skips them (skip:since); their users go in prune_dangling
        kept = []
        for l in renamed:
            if l.kind == "req":
                host = st.objs.get(l.fields[0].split(".", 1)[0])
                it = self.model.iface(host.iface) if host and host.iface else None
                r = it.req_by_name.get(l.fields[0].split(".", 1)[1]) if it else None
                if r and r.get("since", 1) > host.version:
                    continue
                model_apply(st, self.model, l)
            elif l.kind in ("bind", "bind!") and len(l.fields) >= 4:
                try:
                    st.objs[l.fields[1]] = M.Obj(l.fields[1], l.fields[0],
                                                 l.fields[2].split("@", 1)[0], int(l.fields[3]))
                except ValueError:
                    pass
            kept.append(l)
        for off, l in enumerate(kept):
            prog.lines.insert(at + off, l)

    def m_destroy_then_use(self, prog):
        """Insert a destructor then a later use of the same object (as
        rawreq: a protocol error, so mostly at the end of a client's ops)."""
        at, c, st = self._error_site(prog, own=False)
        objs = st.live_objs(client=c) if c else []
        for o in self.rng.sample(objs, k=len(objs)):
            it = self.model.iface(o.iface) if o.iface else None
            if not it:
                continue
            ds = [r for r in it.destructors() if r.get("since", 1) <= o.version]
            if not ds:
                continue
            d = self.rng.choice(ds)
            prog.lines.insert(at, Line("req", ["%s.%s" % (o.name, d["name"])]))
            # a later rawreq use-after-destroy on the wire
            use = [r for r in it.requests if r.get("type") != "destructor"]
            if use:
                r = self.rng.choice(use)
                prog.lines.insert(at + 1, Line("rawreq", [o.name, str(r["opcode"])]))
            return
        return self.m_insert_request(prog)

    def m_req_to_rawreq(self, prog):
        reqs = [(i, l) for i, l in enumerate(prog.lines)
                if l.kind == "req" and "." in (l.fields[0] if l.fields else "")]
        if not reqs:
            return
        # wrong args make it a protocol error: mostly the last request of
        # its client, so that little on that client is skipped after it
        if self.rng.random() < self.ERR_TAIL + self.ERR_OWN:
            cl = op_clients(prog)
            last = {}
            for i, l in enumerate(prog.lines):
                if l.is_op and l.kind not in ("roundtrip", "dispatch", "disconnect", "wait"):
                    last[cl.get(i)] = i
            tail = [(i, l) for i, l in reqs if last.get(cl.get(i)) == i]
            reqs = tail or reqs
        i, line = self.rng.choice(reqs)
        obj, _, rq = line.fields[0].partition(".")
        # find opcode
        st = self._state(prog, upto=i)
        o = st.objs.get(obj)
        opcode = 0
        if o and o.iface:
            it = self.model.iface(o.iface)
            if it and rq in it.req_by_name:
                opcode = it.req_by_name[rq]["opcode"]
        # build rawreq with possibly-wrong args
        newf = [obj, str(opcode)]
        for t in line.fields[1:]:
            if t.startswith("new:"):
                # kept as is: the client types a plain new:NAME from the
                # request's signature, as req does (retyping it made NAME a
                # wl_output, so every later req on NAME was skipped)
                newf.append(t)
            elif self.rng.random() < 0.4:
                newf.append(self.rng.choice(["i:2147483647", "o:null", "u:4294967295",
                                             "o:#305419896", "s:null", "a:"]))
            else:
                newf.append(t)
        line.kind = "rawreq"
        line.fields = newf
        line.raw = None

    def m_bind_bad_version(self, prog):
        if not self.model.globals:
            return
        at, client, st = self._error_site(prog)
        if client is None:
            return
        iface, maxver = self.rng.choice(list(self.model.globals.items()))
        ver = self.rng.choice([0, maxver + 1, maxver + 5, 99, 255])
        nm = self._fresh_name(prog, base="bad")
        self._insert_at(prog, at, Line("bind!", [client, nm, iface, str(ver)]))

    def m_rawreq_garbage(self, prog):
        at, client, st = self._error_site(prog)
        if client is None:
            return
        o = self._rand_live_obj(st, client=client)
        if o and self.rng.random() < 0.8:
            target = o.name
        else:
            # a raw id needs its client (cN#ID; a bare #ID doesn't parse)
            target = "%s#%d" % (client, self.rng.choice([1, 2, 0xf00000, 0x12345678]))
        fields = [target, str(self.rng.randint(0, 20))]
        for _ in range(self.rng.randint(0, 4)):
            fields.append(self.rng.choice(
                ["i:2147483647", "i:-2147483648", "u:4294967295", "o:null",
                 "o:#48879", "s:null", 's:"' + "A" * 32 + '"', "a:deadbeef",
                 "h:closed", "new:g:wl_output:99"]))
        self._insert_at(prog, at, Line("rawreq", fields))

    def m_raw_bytes(self, prog):
        at, client, st = self._error_site(prog)
        if client is None:
            return
        self._insert_at(prog, at, Line("raw", [client, self.rng.choice(RAW_GARBAGE)]))

    def m_extra_client(self, prog):
        used = set()
        for l in prog.lines:
            if l.kind in ("connect",) and l.fields:
                used.add(l.fields[0])
        free = [c for c in CLIENTS if c not in used]
        if not free:
            return
        c = free[0]
        prog.lines.insert(0, Line("connect", [c]))
        # give it a registry bind
        if self.model.globals:
            iface, maxver = self.rng.choice(list(self.model.globals.items()))
            nm = self._fresh_name(prog, base="x")
            prog.lines.insert(1, Line("bind", [c, nm, iface, str(self.rng.randint(1, maxver))]))

    def m_mid_disconnect(self, prog):
        """A disconnect while other clients go on: mostly after the client's
        last op (nothing of its own is lost), sometimes amid its ops."""
        cs = sorted({l.fields[0] for l in prog.lines if l.kind == "connect" and l.fields})
        if not cs:
            return
        c = self.rng.choice(cs)
        if self.rng.random() < self.ERR_TAIL + self.ERR_OWN:
            at = self._client_tail(prog, c)
        else:
            at, st = self._pick_insert(prog)
            at = at if c in st.clients else None
        if at is not None:
            prog.lines.insert(at, Line("disconnect", [c]))

    def m_ctl(self, prog):
        c = self.ctl
        if not c or not (c.samples or c.gen):
            return
        if c.gen and (not c.samples or (c.gen_ratio > 0 and self.rng.random() < c.gen_ratio)):
            cmd = c.gen(self.rng)
        else:
            cmd = self.rng.choice(c.samples)
        if not self._ctl_ok(cmd):
            return
        self._insert_at(prog, self._rand_insert_point(prog),
                        Line("ctl", [quote(cmd)]))

    def _ctl_ok(self, cmd):
        if self.ctl.check is not None:
            return bool(self.ctl.check(cmd))
        if not self.ctl.allow:
            return False
        parts = split_commands(cmd) if self.ctl.chain_max > 1 else [cmd]
        if not parts or len(parts) > self.ctl.chain_max:
            return False
        for raw in parts:
            c = raw.strip(" ")
            if any(p.fullmatch(c) for p in self.ctl.allow):
                continue
            ok = False
            for bp in self.ctl.bind_allow:
                m = bp.match(c)
                if m:
                    sub = c[m.end():].lstrip(" ")
                    if sub and any(p.fullmatch(sub) for p in self.ctl.allow):
                        ok = True
                        break
            if not ok:
                return False
        return True

    def m_invalid_enum(self, prog):
        """Deliberately send a request with an invalid enum or bitfield value
        (just-out-of-range, future-version entry, unknown bitfield bit, or
        random u32) followed by a roundtrip, to exercise the invalid-enum
        conformance oracle on all workers."""
        # 1) Prefer mutating an existing enum-bearing request near the tail
        existing = []
        for i, l in enumerate(prog.lines):
            if l.kind != "req" or not l.fields or "." not in l.fields[0]:
                continue
            if not any(f.startswith(("i:", "u:")) for f in l.fields[1:]):
                continue
            st_i = self._state(prog, upto=i)
            obj_nm, req_nm = l.fields[0].split(".", 1)
            host = st_i.objs.get(obj_nm)
            it = self.model.iface(host.iface) if host and host.iface else None
            r = it.req_by_name.get(req_nm) if it else None
            if r and host.alive and host.client not in st_i.doomed:
                for ai, a in enumerate(r["args"]):
                    if a.get("enum") and ai + 1 < len(l.fields):
                        k = l.fields[ai + 1].split(":", 1)[0]
                        if k in ("i", "u") and not self.model.enum_allowlisted(
                                host.iface, req_nm, a["name"], host.version):
                            existing.append((i, l, ai + 1, a, host, it))

        if existing and self.rng.random() < 0.55:
            # bias toward later ops so a conformant disconnect leaves little dead tail
            i, l, field_idx, a, host, it = existing[-1] if self.rng.random() < 0.6 else self.rng.choice(existing)
            signed = a["type"] == "int"
            bad = self.model.invalid_enum_value(a["enum"], self.rng, host.iface,
                                                host.version, it.protocol, signed=signed)
            if bad is not None:
                l.set_field(field_idx, "%s:%d" % ("i" if signed else "u",
                                                  bad if signed else (bad & 0xffffffff)))
                # ensure a roundtrip follows on this client
                has_rt = any(nl.kind == "roundtrip" and nl.fields == [host.client]
                             for nl in prog.lines[i + 1:])
                if not has_rt:
                    prog.lines.insert(i + 1, Line("roundtrip", [host.client]))
                return

        # 2) Otherwise insert a request with an invalid enum arg at the client tail
        st_end = self._state(prog)
        cands = []
        for o in st_end.live_objs():
            it = self.model.iface(o.iface) if o.iface else None
            if not it:
                continue
            for r in it.requests:
                if r.get("since", 1) > o.version:
                    continue
                eargs = [(ai, a) for ai, a in enumerate(r["args"])
                         if a.get("enum") and a["type"] in ("int", "uint")
                         and not self.model.enum_allowlisted(o.iface, r["name"], a["name"], o.version)]
                if eargs:
                    cands.append((o, it, r, eargs))
        if not cands:
            return
        host, it, req, eargs = self.rng.choice(cands)
        at = self._client_tail(prog, host.client)
        if at is None:
            return
        st = self._state(prog, upto=at)
        if host.name not in st.objs or not st.objs[host.name].alive:
            return
        pre = []
        line = self._build_request_line(host, req, st, prog, pre=pre)
        if line is None:
            return
        ai, a = self.rng.choice(eargs)
        signed = a["type"] == "int"
        bad = self.model.invalid_enum_value(a["enum"], self.rng, host.iface,
                                            host.version, it.protocol, signed=signed)
        if bad is None:
            return
        line.set_field(ai + 1, "%s:%d" % ("i" if signed else "u",
                                          bad if signed else (bad & 0xffffffff)))
        ins = pre + [line, Line("roundtrip", [host.client])]
        for off, l in enumerate(ins):
            prog.lines.insert(at + off, l)

    # -- from-scratch generator --------------------------------------------

    def generate(self, max_ops=None) -> Program:
        max_ops = max_ops or self.rng.choice([8, 15, 25, 40])
        prog = Program([Line(None, [], raw="# wlfz v1")])
        client = "c0"
        prog.lines.append(Line("connect", [client]))
        st = State()
        st.clients.add(client)
        # bind a handful of globals
        if self.model.globals:
            items = list(self.model.globals.items())
            for _ in range(self.rng.randint(2, 6)):
                iface, maxver = self.rng.choice(items)
                ver = self.rng.randint(1, maxver)
                nm = self._fresh_name(prog, base=iface.split("_")[-1])
                prog.lines.append(Line("bind", [client, nm, iface, str(ver)]))
                st.objs[nm] = M.Obj(nm, client, iface, ver)
        # follow creation chains
        for _ in range(max_ops):
            objs = st.live_objs()
            if not objs:
                break
            host = self.rng.choice(objs)
            reqs = self._live_reqs(host)
            if not reqs:
                continue
            req = self.rng.choice(reqs)
            pre = []
            line = self._build_request_line(host, req, st, prog, pre=pre)
            if line is None:
                continue
            prog.lines += pre + [line]
            # update state for new objects
            model_apply(st, self.model, line)
            if self.rng.random() < 0.2:
                prog.lines.append(Line("roundtrip", [client]))
        prog.lines.append(Line("roundtrip", [client]))
        return prog


# IFACE_K, or the per-client alias cN_IFACE_K
_SERVER_NAME_RE = re.compile(r"^(?:c[0-3]_)?(.*)_(\d+)$")
_DIED_HDR = "# wlfz-died: "


def strip_died_header(prog: Program) -> dict[str, int]:
    """Parse and remove `# wlfz-died: c0@12 ...` comment lines from `prog`."""
    died = {}
    keep = []
    for l in prog.lines:
        if not l.is_op and l.raw and l.raw.startswith(_DIED_HDR):
            for tok in l.raw[len(_DIED_HDR):].split():
                c, sep, idx = tok.partition("@")
                if sep and c and idx.isdigit():
                    v = int(idx)
                    if c not in died or v < died[c]:
                        died[c] = v
            continue
        keep.append(l)
    if died:
        prog.lines = keep
    return died


def names_used_strict(line):
    """Names whose absence makes the CLIENT skip the op (unknown_name):
    the host of req/rawreq and literal o:NAME args of req. ($ev refs only
    degrade; rawreq o:NAME args are sent as id 0.)"""
    out = []
    if line.kind == "req" and line.fields:
        out.append(line.fields[0].split(".", 1)[0])
        for t in line.fields[1:]:
            if t.startswith("o:") and not t.startswith(("o:#", "o:$")) and t != "o:null":
                out.append(t[2:])
            elif t.startswith("h:$") and NAME_RE.match(t[3:]):
                out.append(t[3:])
    elif line.kind == "rawreq" and line.fields and "#" not in line.fields[0]:
        out.append(line.fields[0])
    elif line.kind == "name" and len(line.fields) >= 2 and (line.fields[1].startswith("o:$ev:") or line.fields[1].startswith("o:$ev!:")):
        # its host unknown, `name` is skip:unresolved and names nothing
        out.append(line.fields[1].split(":", 2)[2].split(".", 1)[0])
    elif line.kind == "syncobj_signal" and line.fields and NAME_RE.match(line.fields[0]):
        out.append(line.fields[0])
    elif line.kind in ("fd_trunc", "fd_grow", "fd_write", "fd_close") and line.fields and NAME_RE.match(line.fields[0]):
        out.append(line.fields[0])
    return out


# ops m_op_move keeps after every earlier op of their client: a connect
# (after the previous connection's ops), and ops that end a connection
ENDING_OPS = ("connect", "disconnect", "raw", "bind!")

# ops whose first field is their client
CLIENT_OPS = ("connect", "disconnect", "bind", "bind!", "raw", "roundtrip", "dispatch",
              "sendsize")


def _name_client(name, owner):
    """The client of a program name, or of a server-created cN_IFACE_K."""
    c = owner.get(name)
    if c is None:
        m = re.match(r"(c[0-3])_.*_\d+$", name)
        c = m.group(1) if m else None
    return c


def op_clients(prog):
    """{line index: client} for prog's ops that act on a client: the
    client field, or the client of the object they use (the client of a
    name is the one its bind / creating request / `name` op ran on)."""
    owner, out = {}, {}
    for i, l in enumerate(prog.lines):
        if not l.is_op or not l.fields:
            continue
        f = l.fields
        c = None
        if l.kind in CLIENT_OPS:
            c = f[0]
        elif l.kind in ("req", "rawreq"):
            h = f[0].split(".", 1)[0] if l.kind == "req" else f[0]
            c = h.split("#", 1)[0] if "#" in h else _name_client(h, owner)
        elif l.kind == "name" and len(f) >= 2 and (f[1].startswith("o:$ev:") or f[1].startswith("o:$ev!:")):
            c = _name_client(f[1].split(":", 2)[2].split(".", 1)[0], owner)
        elif l.kind == "syncobj_signal" and NAME_RE.match(f[0]):
            c = _name_client(f[0], owner)
        if c is None:
            continue
        out[i] = c
        for nm in names_defined(l):
            owner[nm] = c
    return out


def prune_dangling(prog, model):
    """Drop ops the client skips without sending anything: req/rawreq/name
    ops that use a name no earlier op defines (unknown_name; names are only
    created by bind and new:, plus server-created IFACE_K names, which are
    kept — restricted to observed names when `# wlfz-srv:` is present), ops
    on a client no earlier op connected (no_client) and a connect of a
    client that is connected (already_connected). Removing them never
    changes what is sent; it just stops corpus programs from accumulating
    dead ops. Returns the number of ops dropped."""
    obs_srv = M.parse_srv_header(prog)
    obs_allowed = None
    if obs_srv is not None:
        obs_allowed = set()
        for nm, _, iface in obs_srv:
            obs_allowed.add(nm)
            obs_allowed.add("%s_%s" % (iface, nm.rsplit("_", 1)[1]))
    defined = set()
    # client -> True connected, None maybe (a `connect cN sec` the client
    # skips when no listener takes it), absent: not connected
    conn = {}
    keep, dropped = [], 0
    for l in prog.lines:
        if l.is_op and l.kind in CLIENT_OPS and l.fields:
            c = l.fields[0]
            st = conn.get(c, False)
            if (l.kind == "connect" and st is True) or (l.kind != "connect" and st is False):
                dropped += 1
                continue
            if l.kind == "connect":
                conn[c] = None if l.fields[1:2] == ["sec"] else True
            elif l.kind == "disconnect":
                conn.pop(c, None)
        if l.is_op and l.kind in ("req", "rawreq", "name", "syncobj_signal",
                                  "fd_trunc", "fd_grow", "fd_write", "fd_close"):
            bad = False
            for nm in names_used_strict(l):
                if nm in defined:
                    continue
                m = _SERVER_NAME_RE.match(nm)
                if m and model.iface(m.group(1)):
                    if obs_allowed is None or nm in obs_allowed:
                        continue
                bad = True
                break
            if bad:
                dropped += 1
                continue
        if l.is_op:
            defined.update(names_defined(l))
        keep.append(l)
    if dropped:
        prog.lines = keep
    return dropped


def model_apply(st, model, line):
    from model import _apply_req
    if line.kind == "req":
        try:
            _apply_req(st, model, line)
        except Exception:
            pass

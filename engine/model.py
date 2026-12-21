"""Protocol model loaded from client/protocols.json + a liveness analyzer.

The model answers "what requests can I legally send on this live object?"
and supplies type-correct argument tokens.  The liveness pass walks a
Program and tracks, per client, which named objects are alive and at what
bound version/interface.
"""
from __future__ import annotations

import json
import random
import re

from wlfz import Line, Program, names_defined

INT_MAX = 2 ** 31 - 1
INT_MIN = -(2 ** 31)
BOUNDARY_INTS = [0, 1, -1, 7, 255, 256, 65535, INT_MAX, INT_MIN, 1 << 31,
                 2, 3, 100, -256, 0x7fffffff]
BOUNDARY_UINTS = [0, 1, 7, 255, 256, 65535, 0xffffffff, 1 << 31, 2, 3, 100]
BOUNDARY_SIZES = [0, 1, 4, 256, 4096, 65536, 1 << 20, 16 * (1 << 20)]


class Interface:
    def __init__(self, name, data):
        self.name = name
        self.version = data.get("version", 1)
        self.protocol = data.get("protocol")
        self.requests = data.get("requests", [])
        self.events = data.get("events", [])
        self.req_by_name = {r["name"]: r for r in self.requests}

    def destructors(self):
        return [r for r in self.requests if r.get("type") == "destructor"]


# Requests whose XML spec permits ignoring/clamping invalid enum values,
# or legacy pre-enum boolean arguments (max_ver: 0 = all versions).
ENUM_ALLOWLIST = {
    ("zwlr_layer_surface_v1", "set_keyboard_interactivity", "keyboard_interactivity"): 3,
    ("wl_shell_surface", "set_fullscreen", "method"): 0,
    ("zwp_fullscreen_shell_v1", "present_surface", "method"): 0,
}


class Model:
    def __init__(self, data):
        self.raw = data
        self.interfaces = {n: Interface(n, d)
                           for n, d in data.get("interfaces", {}).items()}
        self.enums = data.get("enums", {})
        self.enum_meta = data.get("enum_meta", {})
        self.globals = data.get("globals", {})
        # interface -> list of request-name producing a new_id of each iface
        self._factories = None

    @classmethod
    def load(cls, path):
        with open(path) as f:
            return cls(json.load(f))

    def iface(self, name):
        return self.interfaces.get(name)

    def enum_allowlisted(self, iface_name, req_name, arg_name, version=1):
        mv = ENUM_ALLOWLIST.get((iface_name, req_name, arg_name))
        if mv is None:
            return False
        return mv == 0 or version <= mv

    def resolve_enum(self, enum_ref, host_iface=None):
        if not enum_ref:
            return None
        if "." in enum_ref:
            return enum_ref
        if host_iface:
            return "%s.%s" % (host_iface, enum_ref)
        return enum_ref

    def enum_info(self, enum_ref, host_iface=None):
        key = self.resolve_enum(enum_ref, host_iface)
        if not key:
            return None
        em = self.enum_meta.get(key)
        if em is not None:
            return em
        d = self.enums.get(key)
        if d is None:
            return None
        iname = key.split(".", 1)[0]
        it = self.interfaces.get(iname)
        return {
            "protocol": it.protocol if it else None,
            "bitfield": False,
            "entries": [{"name": k, "value": v, "since": 1} for k, v in d.items()],
        }

    def enum_values(self, enum_ref, host_iface=None, version=None, host_proto=None):
        em = self.enum_info(enum_ref, host_iface)
        if not em:
            return []
        same_proto = (version is not None and host_proto and em.get("protocol")
                      and host_proto == em.get("protocol"))
        vals = [e["value"] for e in em.get("entries", [])
                if not same_proto or e.get("since", 1) <= version]
        return vals or [e["value"] for e in em.get("entries", [])]

    def invalid_enum_value(self, enum_ref, rng, host_iface=None, version=None,
                           host_proto=None, signed=False):
        """Synthesize an enum/bitfield value invalid for the bound version:
        just-out-of-range, future-version entry, unknown bitfield bit, or random u32."""
        em = self.enum_info(enum_ref, host_iface)
        if not em or not em.get("entries"):
            return None
        entries = em["entries"]
        same_proto = (version is not None and host_proto and em.get("protocol")
                      and host_proto == em.get("protocol"))
        valid_ents = [e for e in entries if not same_proto or e.get("since", 1) <= version]
        future_ents = [e for e in entries if same_proto and e.get("since", 1) > version]

        if em.get("bitfield"):
            mask = 0
            for e in valid_ents:
                mask |= (e["value"] & 0xffffffff)
            if mask == 0xffffffff:
                return None
            # lowest unknown bit
            low_bit = 1
            while low_bit <= 0x80000000 and (mask & low_bit):
                low_bit <<= 1
            cands = [low_bit, (mask | low_bit) & 0xffffffff]
            for fe in future_ents:
                fv = fe["value"] & 0xffffffff
                if fv & ~mask:
                    cands.append(fv)
            # random unknown bit / random u32 with unknown bits
            rbit = 1 << rng.randint(0, 31)
            if rbit & ~mask:
                cands.append(rbit)
            ru32 = (rng.getrandbits(32) & ~mask) or low_bit
            cands.append(ru32)
            cands.append(0xffffffff & ~mask or low_bit)
            return rng.choice(cands)

        valid_vals = {e["value"] for e in valid_ents}
        cands = []
        if valid_vals:
            lo, hi = min(valid_vals), max(valid_vals)
            # just-out-of-range
            for v in (hi + 1, hi + 2, lo - 1):
                if v not in valid_vals and (signed or v >= 0):
                    if -0x80000000 <= v <= 0xffffffff:
                        cands.append(v)
            if 0 not in valid_vals:
                cands.append(0)
            if signed and -1 not in valid_vals:
                cands.append(-1)
            # gap inside range
            if hi - lo <= 64:
                gaps = [v for v in range(max(0, lo), hi) if v not in valid_vals]
                if gaps:
                    cands.append(rng.choice(gaps))
        for fe in future_ents:
            if fe["value"] not in valid_vals:
                cands.append(fe["value"])
        # random u32 / i32 not in valid_vals
        for _ in range(4):
            rv = rng.randint(-0x80000000, 0x7fffffff) if signed else rng.getrandbits(32)
            if rv not in valid_vals:
                cands.append(rv)
                break
        if (0x7fffffff if signed else 0xffffffff) not in valid_vals:
            cands.append(0x7fffffff if signed else 0xffffffff)
        return rng.choice(cands) if cands else None

    def new_id_requests(self, iface_name):
        """Requests on iface that create a new_id, -> (req, arg_index, target_iface)."""
        out = []
        it = self.iface(iface_name)
        if not it:
            return out
        for r in it.requests:
            for ai, a in enumerate(r["args"]):
                if a["type"] == "new_id":
                    out.append((r, ai, a.get("interface")))
        return out

    def factories_for(self, target_iface):
        """[(host_iface, request)] that create a new_id of target_iface."""
        if self._factories is None:
            self._factories = {}
            for hn, it in self.interfaces.items():
                for r in it.requests:
                    for a in r["args"]:
                        if a["type"] == "new_id" and a.get("interface"):
                            self._factories.setdefault(a["interface"], []).append((hn, r))
        return self._factories.get(target_iface, [])


# ---- liveness --------------------------------------------------------------

class Obj:
    __slots__ = ("name", "client", "iface", "version", "alive", "server")

    def __init__(self, name, client, iface, version, server=False):
        self.name = name
        self.client = client
        self.iface = iface
        self.version = version
        self.alive = True
        # created by the compositor (an event's new_id), known to the
        # client as cN_IFACE_K once the event arrived: it may never exist
        self.server = server


class State:
    """Result of a liveness pass up to some line index."""

    def __init__(self):
        self.clients: set[str] = set()
        # connected clients that sent something the compositor kills a
        # connection for (raw garbage, a bind of a version it lacks): what
        # follows on them is skipped by the client, so nothing is
        # generated there
        self.doomed: set[str] = set()
        self.objs: dict[str, Obj] = {}

    def usable_clients(self):
        return sorted(self.clients - self.doomed)

    def live_objs(self, client=None, iface=None, server=False):
        """server: False the program's own objects, True only objects the
        compositor may have created, None both."""
        out = []
        for o in self.objs.values():
            if not o.alive or o.client in self.doomed:
                continue
            if server is not None and o.server != server:
                continue
            if client and o.client != client:
                continue
            if iface and o.iface != iface:
                continue
            out.append(o)
        return out


SRV_HDR = "# wlfz-srv: "
_SRV_NAME_RE = re.compile(r"^(c[0-3])_([A-Za-z_][A-Za-z0-9_]*?)_(\d+)$")


def parse_srv_header(prog: Program):
    """Parse `# wlfz-srv: c0_IFACE_K ...` comment lines from `prog`.
    Returns None when absent (caller falls back to guessing `_0`),
    [] for `# wlfz-srv: -` (client ran and adopted none), or
    [(full_name, client, iface), ...] in observed order."""
    found = False
    seen = set()
    out = []
    for l in prog.lines:
        if not l.is_op and l.raw and l.raw.startswith(SRV_HDR):
            found = True
            body = l.raw[len(SRV_HDR):].strip()
            if not body or body == "-":
                continue
            for tok in body.split():
                m = _SRV_NAME_RE.match(tok)
                if m and tok not in seen:
                    seen.add(tok)
                    out.append((tok, m.group(1), m.group(2)))
    return out if found else None


def analyze(prog: Program, model: Model, upto: int | None = None,
            dead_lines: dict | None = None) -> State:
    st = State()
    observed_srv = parse_srv_header(prog)
    for i, line in enumerate(prog.lines):
        if upto is not None and i >= upto:
            break
        if not line.is_op:
            continue
        k = line.kind
        f = line.fields
        try:
            if k == "connect" and f:
                if f[0] not in st.clients:      # else skip:already_connected
                    st.doomed.discard(f[0])
                st.clients.add(f[0])
            elif k == "disconnect" and f:
                st.clients.discard(f[0])
                st.doomed.discard(f[0])
                for o in st.objs.values():
                    if o.client == f[0]:
                        o.alive = False
            elif k == "raw" and f and f[0] in st.clients:
                st.doomed.add(f[0])
            elif k in ("roundtrip", "dispatch") and f and f[0] in st.clients:
                if observed_srv is None:
                    _adopt_server_objs(st, model, f[0])
                else:
                    _adopt_observed_server_objs(st, model, f[0], observed_srv)
            elif k in ("bind", "bind!") and len(f) >= 4:
                client, name, iface_spec, ver = f[0], f[1], f[2], f[3]
                iface = iface_spec.split("@", 1)[0]
                try:
                    v = int(ver)
                except ValueError:
                    v = 1
                if client not in st.clients:        # skip:no_client
                    continue
                g = model.globals.get(iface)
                if k == "bind" and g:               # the client clamps it
                    v = min(max(v, 1), g)
                st.objs[name] = Obj(name, client, iface, v)
                if k == "bind!" and g and not 1 <= v <= g:
                    st.doomed.add(client)
            elif k == "req" and f:
                _apply_req(st, model, line)
            elif k == "name" and len(f) == 2 and (f[1].startswith("o:$ev:") or f[1].startswith("o:$ev!:")):
                # name NAME o:$ev[!]:OBJ.EVENT.IDX: the object in that event arg
                ref = f[1].split(":", 2)[2]
                obj, ev, idx = ref.rsplit(".", 2)
                host = st.objs.get(obj)
                it = model.iface(host.iface) if host and host.iface else None
                evd = next((e for e in it.events if e["name"] == ev), None) if it else None
                iface = evd["args"][int(idx)].get("interface") if evd else None
                if host:
                    st.objs[f[0]] = Obj(f[0], host.client, iface, host.version)
            elif k == "rawreq" and len(f) >= 2:
                _apply_rawreq(st, model, line)
        except Exception:
            pass
        if dead_lines and id(line) in dead_lines:
            for dc in dead_lines[id(line)]:
                if dc in st.clients:
                    st.doomed.add(dc)
    return st


def _adopt_server_objs(st, model, client):
    """At a point where `client` reads events: the first object of each
    interface an event of its live objects creates (new_id), under the
    name the client gives it, cN_IFACE_0, with its creator's version;
    objects those create in turn too (a tablet pad's groups, their rings)."""
    todo = [o for o in st.objs.values() if o.client == client and o.alive and o.iface]
    while todo:
        o = todo.pop()
        it = model.iface(o.iface)
        if not it:
            continue
        for e in it.events:
            if e.get("since", 1) > o.version:
                continue
            for a in e["args"]:
                t = a.get("interface")
                if a["type"] != "new_id" or not t or not model.iface(t):
                    continue
                nm = "%s_%s_0" % (client, t)
                if nm in st.objs:
                    continue
                no = Obj(nm, client, t, o.version, server=True)
                st.objs[nm] = no
                todo.append(no)


def _creatable_server_ifaces(st, model, client):
    """{iface: max_version} of server-created interfaces reachable from
    live objects of `client` via event new_id args (transitively)."""
    ver = {}
    todo = [(o.iface, o.version) for o in st.objs.values()
            if o.client == client and o.alive and o.iface]
    while todo:
        iname, ov = todo.pop()
        it = model.iface(iname)
        if not it:
            continue
        for e in it.events:
            if e.get("since", 1) > ov:
                continue
            for a in e["args"]:
                t = a.get("interface")
                if a["type"] != "new_id" or not t or not model.iface(t):
                    continue
                tv = min(ov, model.iface(t).version)
                if tv > ver.get(t, 0):
                    ver[t] = tv
                    todo.append((t, tv))
    return ver


def _adopt_observed_server_objs(st, model, client, observed_srv):
    """Populate `st` with the server-created objects the client actually
    adopted on `client`, once a live creator exists for each interface."""
    if not observed_srv:
        return
    creatable = _creatable_server_ifaces(st, model, client)
    for nm, c, iface in observed_srv:
        if c != client or nm in st.objs or not model.iface(iface):
            continue
        v = creatable.get(iface)
        if v is None:
            continue
        st.objs[nm] = Obj(nm, client, iface, v, server=True)


def _apply_rawreq(st, model, line):
    """rawreq HOST OPCODE ARGS / rawreq cN#ID ...: new objects as the
    client creates them (new:NAME:IFACE:VER, or typed from the opcode's
    request on a known host), on the host's client."""
    f = line.fields
    if "#" in f[0]:
        host, client = None, f[0].split("#", 1)[0]
        if client not in st.clients:                # skip:no_client
            return
    else:
        host = st.objs.get(f[0])
        client = host.client if host else "c0"
    spec = None
    it = model.iface(host.iface) if host and host.iface else None
    if it:
        try:
            opc = int(f[1], 0)
        except ValueError:
            opc = -1
        spec = next((r for r in it.requests if r["opcode"] == opc), None)
    for j, t in enumerate(f[2:]):
        if not t.startswith("new:"):
            continue
        parts = t.split(":")
        nm = parts[1]
        if len(parts) >= 4:
            try:
                v = int(parts[3])
            except ValueError:
                v = 1
            st.objs[nm] = Obj(nm, client, parts[2], v)
            continue
        iface = None
        if spec and j < len(spec["args"]) and spec["args"][j]["type"] == "new_id":
            iface = spec["args"][j].get("interface")
        st.objs[nm] = Obj(nm, client, iface, host.version if host else 1)


def _apply_req(st, model, line):
    f = line.fields
    obj_name, _, req_name = f[0].partition(".")
    host = st.objs.get(obj_name)
    client = host.client if host else "c0"
    # new_id args create objects
    for t in f[1:]:
        if t.startswith("new:"):
            parts = t.split(":")
            nm = parts[1]
            if len(parts) >= 4:
                iface, ver = parts[2], parts[3]
                try:
                    v = int(ver)
                except ValueError:
                    v = 1
                st.objs[nm] = Obj(nm, client, iface, v)
            else:
                # typed new_id: look up interface from signature
                iface = None
                ver = host.version if host else 1
                if host:
                    it = model.iface(host.iface)
                    if it and req_name in it.req_by_name:
                        for a in it.req_by_name[req_name]["args"]:
                            if a["type"] == "new_id":
                                iface = a.get("interface")
                st.objs[nm] = Obj(nm, client, iface, ver)
    # destructor kills the host proxy
    if host:
        it = model.iface(host.iface)
        if it and req_name in it.req_by_name and it.req_by_name[req_name].get("type") == "destructor":
            host.alive = False

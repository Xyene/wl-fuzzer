#!/usr/bin/env python3
"""wlfz2c.py: transpile a recorded wl-fuzzer crash case (.wlfz program[s]) into
one standalone C program (repro.c) that reproduces the same compositor abort.

    wlfz2c.py <casedir> [--out DIR] [--target NAME] [--protocols FILE]

<casedir> is a crashes/<hash>/ directory (repro.json + programs/*.wlfz +
report.txt). The emitted repro.c mirrors the reference client (client/src/run.c)
op-for-op: typed `req` ops become the generated libwayland wrapper calls
(xdg_wm_base_get_xdg_surface(...), etc.); bind/rawreq/raw/ctl/fd/roundtrip ops
go through the fixed runtime scaffold (runtime.c.in). `ctl` ops use the
transport of the target (targets/NAME/ctl.c, inlined); NAME comes from
--target, else the case's repro.json, else $WLFZ_TARGET, else "none".

Protocol metadata comes from the client build (client/build/protocols.json and
client/build/gen/sources.txt), so build the client first.
"""
import argparse
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
if REPO not in sys.path:
    sys.path.insert(0, REPO)
CLIENT_BUILD = os.path.join(REPO, "client", "build")


# ---------------------------------------------------------------------------
# metadata
# ---------------------------------------------------------------------------
def load_meta(protocols=None):
    protocols = protocols or os.path.join(CLIENT_BUILD, "protocols.json")
    with open(protocols) as f:
        proto = json.load(f)
    ifaces = proto["interfaces"]
    core = {n for n, v in ifaces.items() if v["protocol"] == "wayland"}
    # interface -> xml path (from the reference generator's sources.txt)
    iface_xml = {}
    sp = os.path.join(os.path.dirname(protocols), "gen", "sources.txt")
    if os.path.exists(sp):
        with open(sp) as f:
            for line in f:
                p = line.split()
                if len(p) >= 3 and not line.startswith("#"):
                    iface_xml[p[0]] = p[2]
    # core interfaces all live in wayland.xml; map them if sources.txt omitted
    core_xml = None
    for n in core:
        if n in iface_xml:
            core_xml = iface_xml[n]
            break
    for n in core:
        iface_xml.setdefault(n, core_xml)
    return proto, ifaces, core, iface_xml


# ---------------------------------------------------------------------------
# .wlfz parsing (mirrors client/src/parse.c, syntax only)
# ---------------------------------------------------------------------------
class ParseError(Exception):
    pass


def tokenize(line):
    toks, c, n = [], 0, len(line)
    while c < n:
        while c < n and line[c] in " \t\r\v\f":
            c += 1
        if c >= n or line[c] == "#":
            break
        start, inq = c, False
        while c < n and (inq or line[c] not in " \t\r\v\f"):
            if inq and line[c] == "\\" and c + 1 < n:
                c += 2
                continue
            if line[c] == '"':
                inq = not inq
            c += 1
        if inq:
            raise ParseError("unterminated string")
        toks.append(line[start:c])
    return toks


def parse_quoted(tok):
    if len(tok) < 2 or tok[0] != '"' or tok[-1] != '"':
        raise ParseError("expected quoted string")
    out = bytearray()
    i, n = 1, len(tok) - 1
    while i < n:
        ch = tok[i]
        if ch == '"':
            raise ParseError("stray quote")
        if ch != "\\":
            out += ch.encode("utf-8", "surrogateescape")
            i += 1
            continue
        i += 1
        if i >= n:
            raise ParseError("dangling backslash")
        e = tok[i]
        simple = {"n": 10, "t": 9, "r": 13, "0": 0, "\\": 92, '"': 34, "'": 39}
        if e in simple:
            out.append(simple[e])
            i += 1
        elif e == "x":
            out.append(int(tok[i + 1:i + 3], 16))
            i += 3
        else:
            raise ParseError("unknown escape")
    return bytes(out)


def parse_num(s, lo=-(1 << 62), hi=1 << 62):
    s = s.strip()
    neg = False
    q = s
    if q[:1] in "+-":
        neg = q[0] == "-"
        q = q[1:]
    base = 10
    if q[:2].lower() == "0x":
        base = 16
        q = q[2:]
    v = int(q, base)
    if v > (1 << 62):
        v = 1 << 62
    r = -v if neg else v
    if r < lo or r > hi:
        raise ParseError("number out of range: %s" % s)
    return r


def parse_fixed(s):
    d = float(s)
    v = d * 256.0
    v = max(-2147483648.0, min(2147483647.0, v))
    return int(round(v)) & 0xFFFFFFFF


class Arg:
    """A parsed op argument, with enough info to emit C for every arg kind."""
    def __init__(self):
        self.kind = None        # i u f s a o new h
        self.src = "lit"        # lit null serial keymap ev newobj rawid
        self.num = 0            # scalar (f stored as raw wl_fixed)
        self.sraw = b""         # string/array bytes
        self.objname = None     # object/new name
        self.ev_event = None
        self.ev_idx = 0
        self.once = False
        self.new_iface = None
        self.new_ver = 0
        self.fdk = None         # shm shm_ro keymap devnull pipe_r pipe_w closed listen_sock
        self.fd_size = 0
        self.fd_byte = None


def parse_ev(v, a):
    d1 = v.find(".")
    d2 = v.find(".", d1 + 1) if d1 >= 0 else -1
    if d1 < 0 or d2 < 0:
        raise ParseError("bad $ev")
    a.src = "ev"
    a.objname = v[:d1]
    a.ev_event = v[d1 + 1:d2]
    a.ev_idx = parse_num(v[d2 + 1:], 0, 20)


def parse_arg(tok):
    a = Arg()
    colon = tok.find(":")
    if colon < 0:
        raise ParseError("bad argument %r" % tok)
    pfx, v = tok[:colon], tok[colon + 1:]
    if pfx in ("i", "u", "f"):
        a.kind = {"i": "i", "u": "u", "f": "f"}[pfx]
        if v == "$serial":
            a.src = "serial"
        elif v == "$keymap_size":
            a.src = "keymap"
        elif v.startswith("$ev:"):
            parse_ev(v[4:], a)
        elif v.startswith("$ev!:"):
            a.once = True
            parse_ev(v[5:], a)
        elif a.kind == "f":
            a.num = parse_fixed(v)
        else:
            a.num = parse_num(v) & 0xFFFFFFFF
        return a
    if pfx == "s":
        a.kind = "s"
        if v == "null":
            a.src = "null"
        elif v.startswith("$ev:"):
            parse_ev(v[4:], a)
        elif v.startswith("$ev!:"):
            a.once = True
            parse_ev(v[5:], a)
        elif v.startswith('"'):
            a.sraw = parse_quoted(v)
        else:
            a.sraw = v.encode("utf-8", "surrogateescape")
        return a
    if pfx == "a":
        a.kind = "a"
        a.sraw = bytes.fromhex(v)
        return a
    if pfx == "o":
        a.kind = "o"
        if v == "null":
            a.src = "null"
        elif v.startswith("#"):
            a.src = "rawid"
            a.num = parse_num(v[1:], 0, 0xFFFFFFFF) & 0xFFFFFFFF
        elif v.startswith("$new:"):
            c = v.find(":", 5)
            a.src = "newobj"
            a.objname = v[5:c]
            a.ev_idx = parse_num(v[c + 1:], 0, 1 << 20)
        elif v.startswith("$ev:"):
            parse_ev(v[4:], a)
        elif v.startswith("$ev!:"):
            a.once = True
            parse_ev(v[5:], a)
        else:
            a.objname = v
        return a
    if pfx == "new":
        a.kind = "new"
        parts = v.split(":")
        a.objname = parts[0]
        if len(parts) >= 3:
            a.new_iface = parts[1]
            a.new_ver = parse_num(parts[2], 0, 0xFFFFFFFF)
        return a
    if pfx == "h":
        a.kind = "h"
        simple = {"keymap", "devnull", "pipe_r", "pipe_w", "closed", "listen_sock"}
        if v in simple:
            a.fdk = v
            return a
        if v == "pipe_w_slow":      # the runtime never reads a pipe_w either
            a.fdk = "pipe_w"
            return a
        ro = v.startswith("shm_ro:")
        if ro or v.startswith("shm:"):
            a.fdk = "shm_ro" if ro else "shm"
            rest = v[7:] if ro else v[4:]
            if ":" in rest:
                szs, bs = rest.split(":", 1)
                a.fd_byte = int(bs, 16)
            else:
                szs = rest
            a.fd_size = parse_num(szs, 0, 16 << 20)
            return a
        raise ParseError("bad fd kind %r" % v)
    raise ParseError("unknown arg prefix %r" % tok)


class Op:
    pass


def parse_client(s):
    if len(s) == 2 and s[0] == "c" and s[1] in "0123":
        return int(s[1])
    raise ParseError("bad client %r" % s)


def parse_program(path):
    ops = []
    with open(path, "rb") as f:
        raw = f.read()
    for lineno, bline in enumerate(raw.split(b"\n"), 1):
        line = bline.decode("utf-8", "surrogateescape")
        toks = tokenize(line)
        if not toks:
            continue
        op = Op()
        op.line = lineno
        op.args = []
        k = toks[0]
        try:
            if k in ("connect", "disconnect", "roundtrip", "dispatch"):
                op.kind = k
                op.client = parse_client(toks[1])
                op.sec = k == "connect" and len(toks) > 2 and toks[2] == "sec"
            elif k == "sendsize":
                op.kind = k
                op.client = parse_client(toks[1])
                op.ms = parse_num(toks[2], 0, 1 << 20)
            elif k == "name":
                # name NEW o:$ev:OBJ.EVENT.IDX
                op.kind = k
                op.name = toks[1]
                op.args = [parse_arg(toks[2])]
                if op.args[0].src != "ev":
                    raise ParseError("name NAME o:$ev:OBJ.EVENT.IDX")
            elif k in ("bind", "bind!"):
                op.kind = "bind"
                op.bang = k == "bind!"
                op.client = parse_client(toks[1])
                op.name = toks[2]
                at = toks[3].find("@")
                op.iface = toks[3][:at] if at >= 0 else toks[3]
                op.k = parse_num(toks[3][at + 1:], 0, 1 << 16) if at >= 0 else 0
                op.ver = parse_num(toks[4], 0, 0xFFFFFFFF)
            elif k == "req":
                op.kind = "req"
                dot = toks[1].find(".")
                op.name = toks[1][:dot]
                op.reqname = toks[1][dot + 1:]
                op.args = [parse_arg(t) for t in toks[2:]]
            elif k == "rawreq":
                op.kind = "rawreq"
                hashd = toks[1].find("#")
                if hashd >= 0:
                    op.client = parse_client(toks[1][:hashd])
                    op.target_id = parse_num(toks[1][hashd + 1:], 0, 0xFFFFFFFF) & 0xFFFFFFFF
                    op.name = None
                else:
                    op.name = toks[1]
                    op.target_id = None
                op.opcode = parse_num(toks[2], 0, 0xFFFF)
                op.args = [parse_arg(t) for t in toks[3:]]
            elif k == "raw":
                op.kind = "raw"
                op.client = parse_client(toks[1])
                op.bytes = bytes.fromhex(toks[2])
            elif k in ("ctl", "ipc"):        # ipc: old name of ctl
                op.kind = "ctl"
                op.cmd = parse_quoted(toks[1])
            elif k == "x11":
                # the sub-command text, interpreted by client/src/x11.c
                if len(toks) < 2:
                    raise ParseError("x11 SUBCOMMAND ARGS...")
                op.kind = "x11"
                op.cmd = " ".join(toks[1:]).encode("utf-8", "surrogateescape")
            elif k == "wait":
                op.kind = "wait"
                op.ms = min(parse_num(toks[1], 0, 1 << 30), 100)
            elif k in ("drain", "xfercheck"):
                # the client's transfer checks: nothing to do here
                op.kind = "note"
            else:
                raise ParseError("unknown op %r" % k)
        except ParseError:
            raise
        except Exception as e:
            raise ParseError("line %d: %s" % (lineno, e))
        ops.append(op)
    return ops


# ---------------------------------------------------------------------------
# C literal helpers
# ---------------------------------------------------------------------------
def c_str(b):
    out = ['"']
    for ch in b:
        if ch == 0x22:
            out.append('\\"')
        elif ch == 0x5C:
            out.append("\\\\")
        elif ch == 0x0A:
            out.append("\\n")
        elif ch == 0x09:
            out.append("\\t")
        elif 0x20 <= ch < 0x7F:
            out.append(chr(ch))
        else:
            out.append("\\x%02x\"\"" % ch)  # terminate hex escape to avoid eating next char
    out.append('"')
    return "".join(out)


def c_bytes(b):
    return "{" + ", ".join("0x%02x" % x for x in b) + "}" if b else "{0}"


# ---------------------------------------------------------------------------
# transpiler
# ---------------------------------------------------------------------------
class Transpiler:
    def __init__(self, ifaces, core, iface_xml):
        self.ifaces = ifaces
        self.core = core
        self.iface_xml = iface_xml
        self.header_set = set()   # interfaces whose header repro.c #includes
        self.meta_set = set()     # interfaces needing event meta (RT_IFACES)
        self.scanned_ifaces = set()  # interfaces whose wl_interface symbol is linked
        self.notes = []

    def req_meta(self, iface, reqname):
        d = self.ifaces.get(iface)
        if not d:
            return None
        for r in d["requests"]:
            if r["name"] == reqname:
                return r
        return None

    def note(self, s):
        self.notes.append(s)

    def need_header(self, iface):
        if iface and iface not in self.core and iface in self.iface_xml:
            self.header_set.add(iface)
        if iface:
            self.meta_set.add(iface)

    def iface_from_name(self, name):
        """Interface for a server auto-name like wl_data_offer_0."""
        m = re.match(r"^(.*)_(\d+)$", name)
        if m and m.group(1) in self.ifaces:
            return m.group(1)
        return None

    def ev_arg_iface(self, iface, ev, idx):
        """Interface of argument idx of event ev of iface (for `name`)."""
        d = self.ifaces.get(iface) if iface else None
        for e in (d or {}).get("events", []):
            if e["name"] == ev and idx < len(e["args"]):
                return e["args"][idx].get("interface")
        return None

    # ---- first pass: object -> interface typing + interface sets ----
    def type_pass(self, programs):
        for ops in programs:
            otype = {}          # name -> interface
            for ci in range(4):
                otype["c%d_display" % ci] = "wl_display"
                otype["c%d_registry" % ci] = "wl_registry"
            for op in ops:
                if op.kind == "bind":
                    otype[op.name] = op.iface
                    self.need_header(op.iface)
                elif op.kind == "req":
                    iface = otype.get(op.name)
                    rm = self.req_meta(iface, op.reqname) if iface else None
                    self.need_header(iface)
                    if rm:
                        for arg, am in zip(op.args, rm["args"]):
                            if am["interface"]:
                                self.need_header(am["interface"])
                            if am["type"] == "new_id" and am["interface"]:
                                otype[arg.objname] = am["interface"]
                            if am["type"] == "new_id" and not am["interface"] and arg.new_iface:
                                otype[arg.objname] = arg.new_iface
                                self.need_header(arg.new_iface)
                    # also pick up object-arg interfaces for $ev/$new typing
                    for arg in op.args:
                        if arg.objname and arg.src in ("newobj",):
                            self.meta_set.add(arg.objname)
                elif op.kind == "name":
                    a = op.args[0]
                    it = self.ev_arg_iface(otype.get(a.objname) or self.iface_from_name(a.objname),
                                           a.ev_event, a.ev_idx)
                    if it:
                        otype[op.name] = it
                        self.need_header(it)
                elif op.kind == "rawreq":
                    for arg in op.args:
                        if arg.kind == "new" and arg.new_iface:
                            otype[arg.objname] = arg.new_iface
                            self.need_header(arg.new_iface)
                # $ev target interfaces (incl. server auto-names)
                for arg in getattr(op, "args", []):
                    if arg.src == "ev":
                        it = otype.get(arg.objname) or self.iface_from_name(arg.objname)
                        if it:
                            self.meta_set.add(it)
                    if arg.src == "newobj":
                        self.meta_set.add(arg.objname)
                    if arg.kind == "o" and arg.objname and not arg.src == "rawid":
                        it = otype.get(arg.objname) or self.iface_from_name(arg.objname)
                        if it:
                            self.meta_set.add(it)
        # transitive closure over event new_id interfaces (server-created objects)
        self.meta_set |= {"wl_registry", "wl_display", "wl_callback"}
        work = list(self.meta_set | self.header_set)
        self.meta_set |= self.header_set
        seen = set()
        while work:
            n = work.pop()
            if n in seen:
                continue
            seen.add(n)
            self.meta_set.add(n)
            d = self.ifaces.get(n)
            if not d:
                continue
            for ev in d["events"]:
                for am in ev["args"]:
                    if am["type"] == "new_id" and am["interface"]:
                        if am["interface"] not in seen:
                            work.append(am["interface"])
        self.meta_set = {n for n in self.meta_set if n in self.ifaces}

    # ---- RT_IFACES table ----
    def emit_rt_ifaces(self):
        L = []
        for n in sorted(self.meta_set):
            d = self.ifaces[n]
            if not d["events"]:
                continue
            for ev in d["events"]:
                if not ev["args"]:
                    continue
                L.append("static const struct rt_argm AEV_%s_%d[] = {" % (ident(n), ev["opcode"]))
                for am in ev["args"]:
                    t = ARGT[am["type"]]
                    iface = '"%s"' % am["interface"] if am["interface"] else "NULL"
                    L.append('\t{\'%s\', "%s", %s},' % (t, am["name"], iface))
                L.append("};")
            L.append("static const struct rt_evm EVS_%s[] = {" % ident(n))
            for ev in d["events"]:
                args = "AEV_%s_%d" % (ident(n), ev["opcode"]) if ev["args"] else "NULL"
                dtor = 1 if ev["type"] == "destructor" else 0
                L.append('\t{"%s", %d, %d, %s},' % (ev["name"], dtor, len(ev["args"]), args))
            L.append("};")
        L.append("const struct rt_iface RT_IFACES[] = {")
        for n in sorted(self.meta_set):
            d = self.ifaces[n]
            wl = "&%s_interface" % n if n in self.scanned_ifaces else "NULL"
            evs = "EVS_%s" % ident(n) if d["events"] else "NULL"
            L.append('\t{"%s", %s, %d, %s},' % (n, wl, len(d["events"]), evs))
        L.append("};")
        L.append("const int RT_N_IFACES = %d;" % len(sorted(self.meta_set)))
        return "\n".join(L)

    # ---- per-arg C expression for a typed req wrapper call ----
    def arg_expr(self, ci, arg, am, tmp):
        """Return (prelude_lines, expr, post_lines) for one typed-request arg."""
        t = am["type"]
        if t in ("int", "uint"):
            cast = "(int32_t)" if t == "int" else "(uint32_t)"
            return [], cast + self.scalar_expr(ci, arg, False), []
        if t == "fixed":
            return [], "(wl_fixed_t)" + self.scalar_expr(ci, arg, True), []
        if t == "string":
            if arg.src == "null":
                return [], "NULL", []
            if arg.src == "ev":
                return [], 'rt_ev_s(%d, "%s", "%s", %d)' % (ci, arg.objname, arg.ev_event, arg.ev_idx), []
            return [], c_str(arg.sraw), []
        if t == "object":
            cast = "(struct %s *)" % am["interface"] if am["interface"] else "(struct wl_proxy *)"
            if arg.src == "null":
                return [], "NULL", []
            if arg.src == "ev":
                return [], cast + 'rt_ev_obj(%d, "%s", "%s", %d)' % (ci, arg.objname, arg.ev_event, arg.ev_idx), []
            if arg.src == "newobj":
                return [], cast + 'rt_new_srv(%d, "%s", %d)' % (ci, arg.objname, arg.ev_idx), []
            return [], cast + 'rt_proxy("%s")' % arg.objname, []
        if t == "array":
            v = "arr%d" % tmp
            pre = ["static const uint8_t %s_d[] = %s;" % (v, c_bytes(arg.sraw)),
                   "struct wl_array %s = { .size = %d, .alloc = %d, .data = (void *)%s_d };"
                   % (v, len(arg.sraw), len(arg.sraw), v)]
            return pre, "&" + v, []
        if t == "fd":
            v = "fd%d" % tmp
            mk = self.fd_maker(arg)
            pre = ["int %s = %s;" % (v, mk)]
            return pre, v, ["if (%s >= 0) close(%s);" % (v, v)]
        return [], "0", []

    def scalar_expr(self, ci, arg, is_fixed):
        if arg.src == "serial":
            return "rt_serial(%d)" % ci
        if arg.src == "keymap":
            return "rt_keymap_size()"
        if arg.src == "ev":
            return 'rt_ev_u(%d, "%s", "%s", %d, %d)' % (ci, arg.objname, arg.ev_event,
                                                        arg.ev_idx, 1 if is_fixed else 0)
        return "0x%xu" % (arg.num & 0xFFFFFFFF)

    def fd_maker(self, arg):
        if arg.fdk in ("shm", "shm_ro"):
            byte = arg.fd_byte if arg.fd_byte is not None else 0
            hb = 1 if arg.fd_byte is not None else 0
            ro = 1 if arg.fdk == "shm_ro" else 0
            return "rt_fd_shm(%du, %d, %d, %d)" % (arg.fd_size, byte, hb, ro)
        if arg.fdk == "keymap":
            return "rt_fd_keymap()"
        if arg.fdk == "devnull":
            return "rt_fd_devnull()"
        if arg.fdk == "pipe_r":
            return "rt_fd_pipe(0)"
        if arg.fdk == "pipe_w":
            return "rt_fd_pipe(1)"
        if arg.fdk == "listen_sock":
            return "rt_fd_listen()"
        return "-1"

    # ---- emit one op into a list of C lines ----
    def emit_op(self, op, otype, L):
        src = self.src_comment(op)
        if op.kind == "connect":
            L.append("\trt_connect%s(%d);%s" % ("_sec" if op.sec else "", op.client, src))
        elif op.kind == "sendsize":
            L.append("\trt_sendsize_set(%d, %d);%s" % (op.client, op.ms, src))
        elif op.kind == "name":
            a = op.args[0]
            L.append('\trt_name("%s", 0, "%s", "%s", %d);%s'
                     % (op.name, a.objname, a.ev_event, a.ev_idx, src))
            it = self.ev_arg_iface(otype.get(a.objname) or self.iface_from_name(a.objname),
                                   a.ev_event, a.ev_idx)
            if it:
                otype[op.name] = it
        elif op.kind == "disconnect":
            L.append("\trt_disconnect(%d);%s" % (op.client, src))
        elif op.kind == "roundtrip":
            L.append("\trt_roundtrip(%d);%s" % (op.client, src))
        elif op.kind == "dispatch":
            L.append("\trt_dispatch(%d);%s" % (op.client, src))
        elif op.kind == "wait":
            L.append("\trt_wait(%d);%s" % (op.ms, src))
        elif op.kind == "note":
            L.append("\t/* (wlfz-client only) */%s" % src)
        elif op.kind == "ctl":
            L.append("\trt_ctl(%s);%s" % (c_str(op.cmd), src))
        elif op.kind == "x11":
            L.append("\trt_x11(%s);%s" % (c_str(op.cmd), src))
        elif op.kind == "bind":
            otype[op.name] = op.iface
            wl = "&%s_interface" % op.iface if (op.iface in self.header_set or op.iface in self.core) else "NULL"
            L.append('\trt_bind(%d, "%s", "%s", %s, %d, %du, %d);%s'
                     % (op.client, op.name, op.iface, wl, op.k, op.ver & 0xFFFFFFFF,
                        1 if op.bang else 0, src))
        elif op.kind == "raw":
            v = "rawb%d" % op.line
            L.append("\t{%s" % src)
            L.append("\t\tstatic const uint8_t %s[] = %s;" % (v, c_bytes(op.bytes)))
            L.append("\t\trt_raw(%d, %s, %d);" % (op.client, v, len(op.bytes)))
            L.append("\t}")
        elif op.kind == "req":
            self.emit_req(op, otype, L, src)
        elif op.kind == "rawreq":
            self.emit_rawreq(op, otype, L, src)

    def src_comment(self, op):
        return "\t/* L%d */" % op.line

    def emit_req(self, op, otype, L, src):
        iface = otype.get(op.name)
        rm = self.req_meta(iface, op.reqname) if iface else None
        if not rm:
            L.append("\t/* L%d: req %s.%s -- no metadata for %s, skipped */"
                     % (op.line, op.name, op.reqname, iface))
            self.note("L%d req %s.%s: unknown interface/request, skipped"
                      % (op.line, op.name, op.reqname))
            return
        # closed fd in a typed req is skipped by the reference client
        for arg, am in zip(op.args, rm["args"]):
            if am["type"] == "fd" and arg.fdk == "closed":
                L.append("\t/* L%d: req %s.%s -- closed fd, skipped (matches reference) */"
                         % (op.line, op.name, op.reqname))
                return
        newarg = None
        for arg, am in zip(op.args, rm["args"]):
            if am["type"] == "new_id":
                newarg = (arg, am)
        ci = op.client_of
        # guards so the client never dereferences a NULL/dead proxy (the
        # reference client skips the op instead); a required object arg that
        # resolves to null is likewise skipped.
        guards = ['rt_proxy("%s")' % op.name]
        pre, call_args, post = [], [], []
        tmp = 0
        skip_null = False
        for arg, am in zip(op.args, rm["args"]):
            if am["type"] == "new_id":
                continue
            p, e, q = self.arg_expr(ci, arg, am, tmp)
            tmp += 1
            pre += p
            post += q
            call_args.append(e)
            if am["type"] == "object" and not am.get("allow_null"):
                if arg.src == "null":
                    skip_null = True
                elif arg.src in ("lit", "ev", "newobj") and arg.objname:
                    guards.append(e)   # object exprs are side-effect-free
        fn = "%s_%s" % (iface, op.reqname)
        target = "(struct %s *)rt_proxy(\"%s\")" % (iface, op.name)
        params = ", ".join([target] + call_args)
        if skip_null:
            L.append("\t/* L%d: req %s.%s -- required object arg is null, skipped (matches reference) */"
                     % (op.line, op.name, op.reqname))
            return
        L.append("\t{%s" % src)
        L.append("\t\tif (%s) {" % " && ".join(guards))
        for p in pre:
            L.append("\t\t\t" + p)
        if newarg:
            ni = newarg[1]["interface"] or newarg[0].new_iface
            otype[newarg[0].objname] = ni
            ret_t = "struct %s *" % ni
            L.append("\t\t\t%s_ret = %s(%s);" % (ret_t, fn, params))
            L.append('\t\t\trt_register(%d, "%s", (struct wl_proxy *)_ret, &%s_interface);'
                     % (ci, newarg[0].objname, ni))
        else:
            L.append("\t\t\t%s(%s);" % (fn, params))
        if rm["type"] == "destructor":
            L.append('\t\t\trt_killed("%s");' % op.name)
        if iface == "wl_fixes" and op.reqname == "destroy_registry" and op.args and \
                op.args[0].objname and op.args[0].src not in ("null", "rawid", "ev", "newobj"):
            L.append('\t\t\trt_destroyed_by_server(%d, "%s");' % (ci, op.args[0].objname))
        for q in post:
            L.append("\t\t\t" + q)
        L.append("\t\t}")
        L.append("\t\trt_flush_now(%d);" % ci)
        L.append("\t}")

    def emit_rawreq(self, op, otype, L, src):
        ci = op.client if op.name is None else op.client_of
        L.append("\t{%s" % src)
        # prebuild fds
        fdvars = {}
        for i, arg in enumerate(op.args):
            if arg.kind == "h" and arg.fdk != "closed":
                v = "rrfd%d_%d" % (op.line, i)
                L.append("\t\tint %s = %s;" % (v, self.fd_maker(arg)))
                fdvars[i] = v
        L.append("\t\tstruct rt_rawarg av[%d];" % max(len(op.args), 1))
        L.append("\t\tmemset(av, 0, sizeof av);")
        for i, arg in enumerate(op.args):
            a = "av[%d]" % i
            if arg.kind in ("i", "u", "f"):
                rk = {"i": "RK_I", "u": "RK_U", "f": "RK_F"}[arg.kind]
                L.append("\t\t%s.k = %s; %s.u = %s;"
                         % (a, rk, a, self.scalar_expr(ci, arg, arg.kind == "f")))
            elif arg.kind == "s":
                if arg.src == "null":
                    L.append("\t\t%s.k = RK_NULLSTR;" % a)
                elif arg.src == "ev":
                    L.append('\t\t%s.k = RK_STR; %s.s = rt_ev_s(%d, "%s", "%s", %d); %s.len = strlen(%s.s);'
                             % (a, a, ci, arg.objname, arg.ev_event, arg.ev_idx, a, a))
                else:
                    L.append("\t\tstatic const char rrs%d_%d[] = %s;" % (op.line, i, c_str(arg.sraw)))
                    L.append("\t\t%s.k = RK_STR; %s.s = rrs%d_%d; %s.len = %d;"
                             % (a, a, op.line, i, a, len(arg.sraw)))
            elif arg.kind == "a":
                L.append("\t\tstatic const uint8_t rra%d_%d[] = %s;" % (op.line, i, c_bytes(arg.sraw)))
                L.append("\t\t%s.k = RK_ARR; %s.data = rra%d_%d; %s.len = %d;"
                         % (a, a, op.line, i, a, len(arg.sraw)))
            elif arg.kind == "o":
                if arg.src == "null":
                    L.append("\t\t%s.k = RK_OBJ_NULL;" % a)
                elif arg.src == "rawid":
                    L.append("\t\t%s.k = RK_OBJ_ID; %s.u = 0x%xu;" % (a, a, arg.num & 0xFFFFFFFF))
                elif arg.src == "ev":
                    L.append('\t\t%s.k = RK_OBJ_ID; %s.u = rt_proxy_id(rt_ev_obj(%d, "%s", "%s", %d));'
                             % (a, a, ci, arg.objname, arg.ev_event, arg.ev_idx))
                elif arg.src == "newobj":
                    L.append('\t\t%s.k = RK_OBJ_ID; %s.u = rt_proxy_id(rt_new_srv(%d, "%s", %d));'
                             % (a, a, ci, arg.objname, arg.ev_idx))
                else:
                    L.append('\t\t%s.k = RK_OBJ_NAME; %s.s = "%s";' % (a, a, arg.objname))
            elif arg.kind == "new":
                if arg.new_iface:
                    otype[arg.objname] = arg.new_iface
                    L.append('\t\t%s.k = RK_NEWID_TYPED; %s.newname = "%s"; %s.newiface = "%s"; %s.newver = %du;'
                             % (a, a, arg.objname, a, arg.new_iface, a, arg.new_ver & 0xFFFFFFFF))
                else:
                    L.append('\t\t%s.k = RK_NEWID_BARE; %s.newname = "%s";' % (a, a, arg.objname))
            elif arg.kind == "h":
                if arg.fdk == "closed":
                    L.append("\t\t%s.k = RK_FD_CLOSED;" % a)
                else:
                    L.append("\t\t%s.k = RK_FD; %s.fd = %s;" % (a, a, fdvars[i]))
        if op.name is None:
            L.append("\t\trt_rawreq(%d, NULL, 0x%xu, 1, %du, av, %d);"
                     % (op.client, op.target_id & 0xFFFFFFFF, op.opcode, len(op.args)))
        else:
            L.append('\t\trt_rawreq(0, "%s", 0, 0, %du, av, %d);'
                     % (op.name, op.opcode, len(op.args)))
        L.append("\t}")

    def emit_program(self, ops, idx):
        otype = {}
        oclient = {}
        for ci in range(4):
            otype["c%d_display" % ci] = "wl_display"
            otype["c%d_registry" % ci] = "wl_registry"
            oclient["c%d_display" % ci] = ci
            oclient["c%d_registry" % ci] = ci
        L = ["static void program_%03d(void)" % idx, "{",
             "\trt_reset();   /* fresh connections + name scope per program */"]
        uses_x11 = any(op.kind == "x11" for op in ops)
        if uses_x11:
            L.append("\tx11_program_begin();")
        for op in ops:
            # resolve the client index each op acts on
            if op.kind in ("connect", "disconnect", "roundtrip", "dispatch", "raw"):
                cl = op.client
            elif op.kind == "bind":
                cl = op.client
                oclient[op.name] = op.client
            elif op.kind == "req":
                cl = oclient.get(op.name, 0)
            elif op.kind == "rawreq":
                cl = op.client if op.name is None else oclient.get(op.name, 0)
            else:
                cl = 0
            op.client_of = cl
            self.emit_op(op, otype, L)
            # propagate client to any new objects created this op
            if op.kind == "req":
                for arg in op.args:
                    if arg.objname and arg.kind == "new":
                        oclient[arg.objname] = cl
            if op.kind == "rawreq":
                for arg in op.args:
                    if arg.kind == "new":
                        oclient[arg.objname] = cl
        if uses_x11:
            L.append("\tx11_program_end(rt_now_ms() + 500);   /* final X sync, hang up */")
        L.append("}")
        return "\n".join(L)


# ---------------------------------------------------------------------------
# module helpers
# ---------------------------------------------------------------------------
ARGT = {"int": "i", "uint": "u", "fixed": "f", "string": "s",
        "object": "o", "new_id": "n", "array": "a", "fd": "h"}


def ident(s):
    return re.sub(r"[^A-Za-z0-9_]", "_", s)


def header_basename(xml_path):
    return os.path.splitext(os.path.basename(xml_path))[0]


def _is_ours(loc, rules):
    if not loc or rules.not_ours.search(loc):
        return False
    return bool(rules.ours.search(loc)) if rules.ours else True


def parse_report(path, rules):
    """Return (top_frames, component_path) from a symbolized report.txt."""
    frames, comp = [], None
    if not os.path.exists(path):
        return frames, comp
    with open(path, errors="replace") as f:
        txt = f.read()
    for m in re.finditer(r"#\d+\s+0x[0-9a-f]+\s+in\s+(\S+)\s+(\.\.?/\S+|\S+\.c:\d+)", txt):
        fn, loc = m.group(1), m.group(2)
        frames.append((fn, loc))
    if not frames:
        for m in re.finditer(r"#\d+\s+0x[0-9a-f]+\s+in\s+(\S+)", txt):
            frames.append((m.group(1), ""))
    for fn, loc in frames:
        if _is_ours(loc, rules):
            comp = loc
            break
    return frames, comp


def owning_component(comp, rules):
    """Source directory of the first own frame: subprojects/wlroots/types/x.c
    -> wlroots/types."""
    if not comp:
        return "unknown"
    path = comp.split(":")[0]
    while path.startswith("../") or path.startswith("./"):
        path = path.split("/", 1)[1]
    for pre in rules.strip_prefixes:
        if path.startswith(pre):
            path = path[len(pre):]
    if path.startswith("subprojects/"):
        path = path[len("subprojects/"):]
    return os.path.dirname(path) or path


def target_code(name):
    """The target's ctl transport with client/src/target.h inlined."""
    with open(os.path.join(REPO, "client", "src", "target.h")) as f:
        hdr = f.read()
    with open(os.path.join(REPO, "targets", name, "ctl.c")) as f:
        code = f.read()
    code = code.replace('#include "target.h"', hdr)
    code = re.sub(r"^#define _GNU_SOURCE\b.*\n", "", code, flags=re.M)
    return "/* ---- target %s: targets/%s/ctl.c ---- */\n%s" % (name, name, code.strip())


def x11_code():
    """client/src/x11.c (the `x11` ops, libxcb) with x11.h inlined, and
    rt_x11 on top of it."""
    with open(os.path.join(REPO, "client", "src", "x11.h")) as f:
        hdr = f.read()
    with open(os.path.join(REPO, "client", "src", "x11.c")) as f:
        code = f.read()
    code = code.replace('#include "x11.h"', hdr)
    code = re.sub(r"^#define _GNU_SOURCE\b.*\n", "", code, flags=re.M)
    return ("/* ---- x11 ops: client/src/x11.c ---- */\n#define WLFZ_X11 1\n%s\n\n"
            "static void rt_x11(const char *cmd)\n{\n\tconst char *why = NULL;\n"
            "\tif (x11_exec(cmd, strlen(cmd), rt_now_ms() + RT_ROUNDTRIP_MS, &why) != X11_OK)\n"
            "\t\tfprintf(stderr, \"x11 skipped (%%s): %%s\\n\", why ? why : \"?\", cmd);\n}"
            % code.strip())


# ---------------------------------------------------------------------------
# assembly
# ---------------------------------------------------------------------------
def build(casedir, outdir, target=None, protocols=None):
    proto, ifaces, core, iface_xml = load_meta(protocols)
    repro = {}
    rp = os.path.join(casedir, "repro.json")
    if os.path.exists(rp):
        with open(rp) as f:
            repro = json.load(f)
    if not target:
        target = ((repro.get("target_spec") or {}).get("target")
                  or os.environ.get("WLFZ_TARGET") or "none")
    import targets
    from harness import classify
    rules = getattr(targets.load(target), "RULES", classify.DEFAULT_RULES)
    progdir = os.path.join(casedir, "programs")
    prog_paths = sorted(os.path.join(progdir, p) for p in os.listdir(progdir)
                        if p.endswith(".wlfz")) if os.path.isdir(progdir) else []
    if "programs" in repro:
        prog_paths = [os.path.join(casedir, p) for p in repro["programs"]]
    programs = []
    prog_errs = []
    for p in prog_paths:
        try:
            programs.append(parse_program(p))
        except ParseError as e:
            # the reference client runs zero ops of a program with a parse
            # error, so emit it empty and record the reason.
            programs.append([])
            prog_errs.append("%s: %s" % (os.path.basename(p), e))

    tp = Transpiler(ifaces, core, iface_xml)
    tp.type_pass(programs)

    uses_keymap = any(
        (a.src == "keymap") or (a.kind == "h" and a.fdk == "keymap")
        for ops in programs for op in ops for a in getattr(op, "args", []))

    # Core (wl_*) comes from the wayland.xml the client was built with, which
    # may be newer than the system libwayland's (wl_fixes, ...). Generate it
    # as "wayland-core" and #include it first, so extension headers' later
    # <wayland-client.h> is skipped (same WAYLAND_CLIENT_PROTOCOL_H guard).
    core_xml = iface_xml.get("wl_display")
    CORE_BASE = "wayland-core"

    # interfaces defined per XML (for the link-time reference closure)
    xml_ifaces = {}
    for n, xp in iface_xml.items():
        xml_ifaces.setdefault(xp, set()).add(n)

    def iface_refs(n):
        d = ifaces.get(n)
        refs = set()
        if d:
            for m in d["requests"] + d["events"]:
                for am in m["args"]:
                    if am["interface"]:
                        refs.add(am["interface"])
        return refs

    # build the XML scan set: header_set's XMLs + wayland-core, closed over
    # every interface a scanned XML references (e.g. wlr-layer-shell -> xdg_popup)
    xmls = {}   # basename -> xml path (what build.sh copies + scans)
    if core_xml:
        xmls[CORE_BASE] = core_xml
    for n in tp.header_set:
        xp = iface_xml.get(n)
        if xp:
            xmls[CORE_BASE if xp == core_xml else header_basename(xp)] = xp
    changed = True
    while changed:
        changed = False
        for xp in list(xmls.values()):
            for n in xml_ifaces.get(xp, ()):
                for r in iface_refs(n):
                    rxp = iface_xml.get(r)
                    if not rxp:
                        continue
                    b = CORE_BASE if rxp == core_xml else header_basename(rxp)
                    if b not in xmls:
                        xmls[b] = rxp
                        changed = True
    # every interface defined by a scanned XML has a linked wl_interface symbol
    tp.scanned_ifaces = set()
    for xp in xmls.values():
        tp.scanned_ifaces |= xml_ifaces.get(xp, set())

    # repro.c #includes: the generated core header first, then the extension
    # headers whose wrappers/types it actually calls (header_set).
    ext_headers = sorted({header_basename(iface_xml[n]) for n in tp.header_set
                          if iface_xml.get(n) and iface_xml[n] != core_xml})
    includes = ['#include "%s-client-protocol.h"' % CORE_BASE]
    includes += ['#include "%s-client-protocol.h"' % b for b in ext_headers]

    frames, comp = parse_report(os.path.join(casedir, "report.txt"), rules)
    uses_x11 = any(op.kind == "x11" for ops in programs for op in ops)
    if any(op.kind == "ctl" for ops in programs for op in ops) and target == "none":
        tp.note("ctl ops present but target is none: they are skipped (pass --target)")
    chash = os.path.basename(os.path.abspath(casedir))

    # ---- header comment ----
    hc = ["/*", " * repro.c -- standalone reproducer for wl-fuzzer crash %s" % chash,
          " *"]
    hc.append(" * kind:      %s" % repro.get("kind", "?"))
    hc.append(" * summary:   %s" % repro.get("summary", "?"))
    hc.append(" * stack_sig: %s" % repro.get("stack_sig", "?"))
    hc.append(" * target:    %s" % target)
    hc.append(" * component: %s" % owning_component(comp, rules))
    hc.append(" *")
    hc.append(" * top frames (from report.txt):")
    shown = 0
    for fn, loc in frames:
        if not _is_ours(loc, rules):
            continue   # skip sanitizer / libc / library frames
        hc.append(" *   %s\t%s" % (fn, loc))
        shown += 1
        if shown >= 5:
            break
    if not shown:
        hc.append(" *   (see report.txt; stack_sig above)")
    hc.append(" *")
    hc.append(" * programs: %s" % ", ".join(os.path.basename(p) for p in prog_paths))
    hc.append(" *")
    scan = " ".join("%s.xml" % b for b in sorted(xmls))
    hc.append(" * protocols: %s" % (", ".join(sorted(xmls)) or "core only"))
    hc.append(" *")
    hc.append(" * build (run ./build.sh, which runs these):")
    hc.append(" *   for x in %s; do wayland-scanner client-header $x ${x%%.xml}-client-protocol.h;" % scan)
    hc.append(" *     wayland-scanner private-code $x ${x%.xml}-protocol.c; done")
    cc = ("cc -O0 -g repro.c *-protocol.c $(pkg-config --cflags --libs wayland-client%s)%s -o repro"
          % (" xcb xcb-shape xcb-xfixes" if uses_x11 else "", " -lxkbcommon" if uses_keymap else ""))
    hc.append(" *   %s" % cc)
    hc.append(" * run:")
    env_hint = getattr(targets.load(target), "CTL_ENV", "")
    hc.append(" *   WAYLAND_DISPLAY=... XDG_RUNTIME_DIR=... %s%s./repro"
              % ("%s=... " % env_hint if env_hint else "",
                 "WLFZ_DISPLAY=:N " if uses_x11 else ""))
    hc.append(" *")
    hc.append(" * Generated by wlfz2c.py; mirrors client/src/run.c op-for-op.")
    for pe in prog_errs:
        tp.note("parse error (program run as empty, matches reference): %s" % pe)
    if tp.notes:
        hc.append(" *")
        hc.append(" * transpiler notes:")
        for nt in tp.notes:
            hc.append(" *   - %s" % nt)
    hc.append(" */")

    # ---- split the runtime template ----
    with open(os.path.join(HERE, "runtime.c.in")) as f:
        rt = f.read()
    rt_types, rt_funcs = rt.split("/*@@SPLIT@@*/")

    out = []
    out.append("\n".join(hc))
    out.append("")
    out.append("#define _GNU_SOURCE 1   /* must precede every system header */")
    if uses_keymap:
        out.append("#define RT_USE_KEYMAP 1")
        out.append("#include <xkbcommon/xkbcommon.h>")
    out.append(rt_types.strip())
    for inc in includes:
        out.append(inc)
    out.append("")
    out.append("/* ---- event metadata for the interfaces this case touches ---- */")
    out.append(tp.emit_rt_ifaces())
    out.append("")
    out.append(target_code(target))
    out.append("")
    out.append(rt_funcs.strip())
    out.append("")
    if uses_x11:
        out.append(x11_code())
        out.append("")
    out.append("/* ======================= recorded program(s) ======================= */")
    for i, ops in enumerate(programs):
        out.append(tp.emit_program(ops, i))
        out.append("")
    out.append("int main(void)")
    out.append("{")
    out.append("\tsignal(SIGPIPE, SIG_IGN);")
    for i in range(len(programs)):
        out.append("\tprogram_%03d();" % i)
    out.append("\t/* settle so a late abort is still attributed to this run */")
    for i in range(4):
        out.append("\tif (rt_c[%d].connected && !rt_c[%d].dead) rt_roundtrip(%d);" % (i, i, i))
    out.append("\treturn 0;")
    out.append("}")

    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, "repro.c"), "w") as f:
        f.write("\n".join(out) + "\n")

    manifest = {
        "hash": chash,
        "kind": repro.get("kind"),
        "summary": repro.get("summary"),
        "stack_sig": repro.get("stack_sig"),
        "target": target,
        "component": owning_component(comp, rules),
        "programs": [os.path.basename(p) for p in prog_paths],
        "protocols": sorted(xmls.keys()),
        "xmls": {b: p for b, p in sorted(xmls.items())},
        "uses_keymap": uses_keymap,
        "uses_x11": uses_x11,
        "notes": tp.notes,
    }
    with open(os.path.join(outdir, "repro_c.manifest.json"), "w") as f:
        json.dump(manifest, f, indent=1)
    return manifest


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("casedir")
    ap.add_argument("--out", default=None)
    ap.add_argument("--target", default=None,
                    help="target whose ctl transport is inlined (default: from repro.json)")
    ap.add_argument("--protocols", default=None,
                    help="protocols.json (default client/build/protocols.json)")
    a = ap.parse_args()
    outdir = a.out or os.path.join(a.casedir, "repro_c")
    m = build(a.casedir, outdir, target=a.target, protocols=a.protocols)
    print("wrote %s/repro.c  (protocols: %s%s)"
          % (outdir, ", ".join(m["protocols"]) or "core only",
             "; +keymap" if m["uses_keymap"] else ""))
    for nt in m["notes"]:
        print("  note:", nt)


if __name__ == "__main__":
    main()

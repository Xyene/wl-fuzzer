#!/usr/bin/env python3
"""Static lint of .wlfz seeds against client/protocols.json (type/arity/since/iface)."""
import json, re, shlex, sys, os

proto = json.load(open(sys.argv[1]))
IF = proto["interfaces"]
GL = proto["globals"]
PFX = {"int": "i", "uint": "u", "fixed": "f", "string": "s", "object": "o",
       "new_id": "new", "array": "a", "fd": "h"}


def toks(line):
    out, cur, q = [], "", False
    i = 0
    while i < len(line):
        ch = line[i]
        if q:
            cur += ch
            if ch == "\\":
                cur += line[i + 1]; i += 1
            elif ch == '"':
                q = False
        elif ch == '"':
            q = True; cur += ch
        elif ch.isspace():
            if cur: out.append(cur); cur = ""
        else:
            cur += ch
        i += 1
    if cur: out.append(cur)
    return out


def lint(path):
    errs = []
    names = {}  # name -> (iface, ver, client, dead)
    clients = set()
    kind_invalid = "/invalid/" in path
    for ln, line in enumerate(open(path), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        t = toks(line)
        op = t[0]
        if op == "connect":
            clients.add(t[1])
            names[f"{t[1]}_registry"] = ("wl_registry", 1, t[1], False)
            names[f"{t[1]}_display"] = ("wl_display", 1, t[1], False)
        elif op == "disconnect":
            clients.discard(t[1])
        elif op in ("bind", "bind!"):
            c, nm, iface, ver = t[1], t[2], t[3].split("@")[0], int(t[4])
            if c not in clients:
                errs.append((ln, f"bind on unconnected {c}"))
            if iface not in GL:
                errs.append((ln, f"not a global {iface}"))
            elif op == "bind":
                if ver != GL[iface]:
                    errs.append((ln, f"bind {iface} at {ver} != advertised {GL[iface]}"))
                ver = min(ver, GL[iface])
            if nm in names and not names[nm][3]:
                errs.append((ln, f"name reuse {nm}"))
            names[nm] = (iface, ver, c, False)
        elif op in ("req", "rawreq"):
            if op == "req":
                obj, rq = t[1].split(".", 1)
            else:
                obj, rq = t[1], int(t[2])
            args = t[2:] if op == "req" else t[3:]
            if obj not in names:
                m = re.match(r"(?:(c[0-3])_)?(.*)_(\d+)$", obj)
                if m and m.group(2) in IF:
                    names[obj] = (m.group(2), IF[m.group(2)]["version"], m.group(1), False)
                else:
                    errs.append((ln, f"unknown name {obj}"))
                    continue
            iface, ver, c, dead = names[obj]
            if c and c not in clients:
                errs.append((ln, f"{obj} on disconnected client {c}"))
            if op == "rawreq":
                continue
            if dead:
                errs.append((ln, f"req on dead {obj}"))
            reqs = {r["name"]: r for r in IF[iface]["requests"]}
            if rq not in reqs:
                errs.append((ln, f"{iface} has no request {rq}"))
                continue
            r = reqs[rq]
            if r["since"] > ver:
                errs.append((ln, f"{iface}.{rq} since {r['since']} > bound {ver}"))
            if len(args) != len(r["args"]):
                errs.append((ln, f"{iface}.{rq} wants {len(r['args'])} args, got {len(args)}"))
                continue
            for a, spec in zip(args, r["args"]):
                p = a.split(":", 1)[0]
                if p != PFX[spec["type"]]:
                    errs.append((ln, f"{iface}.{rq}.{spec['name']}: {spec['type']} given {a}"))
                    continue
                if p == "new":
                    nn = a.split(":")[1]
                    ni = spec["interface"] or a.split(":")[2]
                    if nn in names and not names[nn][3]:
                        errs.append((ln, f"name reuse {nn}"))
                    names[nn] = (ni, ver, c, False)
                elif p == "o":
                    ref = a[2:]
                    if ref == "null":
                        if not spec["allow_null"]:
                            errs.append((ln, f"null for non-nullable {spec['name']}"))
                    elif ref.startswith("$") or ref.startswith("#"):
                        pass
                    else:
                        if ref not in names:
                            m = re.match(r"(?:(c[0-3])_)?(.*)_(\d+)$", ref)
                            if m and m.group(2) in IF:
                                names[ref] = (m.group(2), 1, m.group(1), False)
                            else:
                                errs.append((ln, f"unknown obj ref {ref}"))
                                continue
                        ri = names[ref][0]
                        if spec["interface"] and ri != spec["interface"]:
                            errs.append((ln, f"{spec['name']} wants {spec['interface']} got {ri}"))
                        if names[ref][3]:
                            errs.append((ln, f"ref to dead {ref}"))
                        if names[ref][2] and c and names[ref][2] != c:
                            errs.append((ln, f"cross-client ref {ref}"))
                elif p == "h":
                    if not re.match(r"h:(shm:\d+(:[0-9a-fA-F]{2})?|shm_ro:\d+|keymap|devnull|pipe_r|pipe_w|pipe_w_slow|closed)$", a):
                        errs.append((ln, f"bad handle {a}"))
            if r["type"] == "destructor":
                names[obj] = (iface, ver, c, True)
        elif op in ("roundtrip", "dispatch"):
            if t[1] not in clients:
                errs.append((ln, f"{op} on unconnected {t[1]}"))
        elif op in ("ctl", "wait", "raw", "drain", "xfercheck"):
            pass
        else:
            errs.append((ln, f"unknown op {op}"))
    return errs


bad = 0
for p in sys.argv[2:]:
    e = lint(p)
    for ln, m in e:
        print(f"{p}:{ln}: {m}")
    bad += bool(e)
print(f"{bad} files with issues / {len(sys.argv) - 2}")

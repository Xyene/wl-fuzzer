#!/usr/bin/env python3
"""Generate protocol tables for wlfz-client and build/protocols.json.

Steps:
  1. collect protocol XMLs in priority order: each --xml (a file, or a
     directory: stable/staging/unstable subdirectories in that order, else
     every *.xml below it), then the system wayland.xml and
     wayland-protocols (pkg-config). Dedupe by interface name: the first
     copy wins, and a file that partially overlaps earlier ones is skipped;
  2. run wayland-scanner private-code + client-header per XML into build/gen/,
     renaming every `X_interface` symbol to `wlfz_X_interface` so our tables
     never clash with the ones exported by the system libwayland-client;
  3. emit build/gen/wlfz_registry.c (name -> wl_interface* plus a side table
     with arg names, destructor flags and since versions);
  4. write build/protocols.json for the engine: interfaces, enums and the
     globals the compositor advertises, from --globals FILE (lines of
     "interface version") or --live (the registry of $WAYLAND_DISPLAY).

Usage: gen_protocols.py [--xml PATH]... [--globals FILE | --live]
                        [--write-globals FILE]
"""
import argparse
import glob
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
BUILD = os.path.join(HERE, "build")
GEN = os.path.join(BUILD, "gen")

ARGTYPES = {"int": "i", "uint": "u", "fixed": "f", "string": "s",
            "object": "o", "new_id": "n", "array": "a", "fd": "h"}


def pkg_datadir(pkg):
    try:
        r = subprocess.run(["pkg-config", "--variable=pkgdatadir", pkg],
                           capture_output=True, text=True)
    except OSError:
        return None
    d = r.stdout.strip()
    return d if r.returncode == 0 and os.path.isdir(d) else None


def expand(path):
    if os.path.isfile(path):
        return [path]
    if not os.path.isdir(path):
        print(f"note: protocol source {path} does not exist", file=sys.stderr)
        return []
    subs = [os.path.join(path, s) for s in ("stable", "staging", "unstable")]
    if any(os.path.isdir(d) for d in subs):
        out = []
        for d in subs:
            out += sorted(glob.glob(os.path.join(d, "**", "*.xml"), recursive=True))
        return out
    return sorted(glob.glob(os.path.join(path, "**", "*.xml"), recursive=True))


def xml_sources(extra):
    out = []
    for p in extra:
        # absolute, since the paths are written to build/gen/sources.txt
        # and read from other directories (repro_c/wlfz2c.py)
        out += expand(os.path.abspath(p))
    wl = pkg_datadir("wayland-scanner") or "/usr/share/wayland"
    out += expand(os.path.join(wl, "wayland.xml"))
    wp = pkg_datadir("wayland-protocols")
    if wp:
        out += expand(wp)
    # fallback-*.xml (e.g. wl_fixes for a system wayland.xml older than
    # 1.24) come last: any other copy of their interfaces wins
    fb = [p for p in out if os.path.basename(p).startswith("fallback-")]
    out = [p for p in out if p not in fb] + fb
    seen, uniq = set(), []
    for p in out:
        r = os.path.realpath(p)
        if r not in seen:
            seen.add(r)
            uniq.append(p)
    return uniq


def ident(s):
    return re.sub(r"[^A-Za-z0-9_]", "_", s)


def parse_int(v):
    v = v.strip()
    return int(v, 16) if v.lower().startswith("0x") else int(v)


def parse_msg(el, opcode, iface_name):
    args = []
    for a in el.findall("arg"):
        en = a.get("enum")
        if en and "." not in en:
            en = f"{iface_name}.{en}"
        args.append({
            "name": a.get("name"),
            "type": a.get("type"),
            "interface": a.get("interface"),
            "allow_null": a.get("allow-null") == "true",
            "enum": en,
        })
    return {"name": el.get("name"), "opcode": opcode,
            "since": int(el.get("since", "1")),
            "type": el.get("type"), "args": args}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--xml", action="append", default=[],
                    help="protocol XML file or directory, highest priority first")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--globals", help="file of 'interface version' lines")
    g.add_argument("--live", action="store_true",
                   help="read the globals of the compositor at $WAYLAND_DISPLAY")
    ap.add_argument("--write-globals", help="also write the globals to this file")
    args = ap.parse_args()
    if os.path.isdir(GEN):
        shutil.rmtree(GEN)
    os.makedirs(GEN)

    seen = {}           # iface name -> source file
    interfaces = {}     # name -> json dict
    enums = {}
    enum_meta = {}
    order = []          # (protocol, iface name)
    cfiles = []
    skipped_files = []
    for path in xml_sources(args.xml):
        tree = ET.parse(path)
        root = tree.getroot()
        pname = root.get("name")
        ifs = root.findall("interface")
        new = [i for i in ifs if i.get("name") not in seen]
        if not new:
            skipped_files.append(path)
            continue
        src = path
        if len(new) != len(ifs):
            # partial overlap (e.g. unstable xdg-shell v5 vs stable): its
            # interfaces would silently bind to the other copy's types, so
            # drop the whole file rather than mix definitions.
            print(f"note: {path}: overlaps {[i.get('name') for i in ifs if i not in new]}"
                  f"; skipping file", file=sys.stderr)
            skipped_files.append(path)
            continue
        base = os.path.splitext(os.path.basename(path))[0]
        if base == "wayland":
            base = "wayland-core"
        if os.path.exists(os.path.join(GEN, base + "-protocol.c")):
            base = base + "-" + ident(pname)
        for i in new:
            name = i.get("name")
            seen[name] = path
            reqs = [parse_msg(r, n, name) for n, r in enumerate(i.findall("request"))]
            evs = [parse_msg(e, n, name) for n, e in enumerate(i.findall("event"))]
            interfaces[name] = {"version": int(i.get("version", "1")),
                                "protocol": pname, "requests": reqs, "events": evs}
            for e in i.findall("enum"):
                vals = {}
                entries = []
                for ent in e.findall("entry"):
                    ev = parse_int(ent.get("value"))
                    vals[ent.get("name")] = ev
                    entries.append({
                        "name": ent.get("name"),
                        "value": ev,
                        "since": int(ent.get("since", "1")),
                    })
                ekey = f"{name}.{e.get('name')}"
                enums[ekey] = vals
                enum_meta[ekey] = {
                    "protocol": pname,
                    "bitfield": e.get("bitfield") == "true",
                    "entries": entries,
                }
            order.append(name)
        cpath = os.path.join(GEN, base + "-protocol.c")
        hpath = os.path.join(GEN, base + "-client-protocol.h")
        for mode, out in (("private-code", cpath), ("client-header", hpath)):
            r = subprocess.run(["wayland-scanner", mode, src, out],
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            if r.returncode != 0:
                sys.exit(f"wayland-scanner {mode} {src} failed:\n{r.stdout}")
        with open(cpath) as f:
            code = f.read()
        code = re.sub(r"\b([A-Za-z_][A-Za-z0-9_]*)_interface\b", r"wlfz_\1_interface", code)
        code = code.replace("struct wlfz_wl_interface", "struct wl_interface")
        with open(cpath, "w") as f:
            f.write(code)
        cfiles.append(cpath)

    # sanity: every referenced interface must be defined
    for name, d in interfaces.items():
        for m in d["requests"] + d["events"]:
            for a in m["args"]:
                if a["interface"] and a["interface"] not in interfaces:
                    sys.exit(f"error: {name}.{m['name']} references unknown {a['interface']}")

    write_registry(interfaces, sorted(interfaces), enum_meta)

    if args.live:
        globs = live_globals()
    elif args.globals:
        globs = read_globals_txt(args.globals)
    else:
        globs = []
        print("note: no --globals or --live: protocols.json lists no globals",
              file=sys.stderr)
    if args.write_globals:
        with open(args.write_globals + ".tmp", "w") as f:
            for n, v in sorted(set(globs)):
                f.write(f"{n} {v}\n")
        os.replace(args.write_globals + ".tmp", args.write_globals)
    gmap = {}
    for n, v in globs:
        gmap[n] = max(v, gmap.get(n, 0))
    # the engine binds only what the client can speak: a global missing
    # from the table is dropped, a newer one capped at the table's version
    bad = 0
    for n, v in sorted(gmap.items()):
        if n not in interfaces:
            print(f"WARNING: global {n} not in protocol table: dropped", file=sys.stderr)
            del gmap[n]
            bad += 1
        elif v > interfaces[n]["version"]:
            print(f"WARNING: global {n} v{v} > table v{interfaces[n]['version']}: "
                  f"capped", file=sys.stderr)
            gmap[n] = interfaces[n]["version"]
            bad += 1
    doc = {"interfaces": {n: interfaces[n] for n in sorted(interfaces)},
           "enums": {k: enums[k] for k in sorted(enums)},
           "enum_meta": {k: enum_meta[k] for k in sorted(enum_meta)},
           "globals": {n: gmap[n] for n in sorted(gmap)}}
    tmp = os.path.join(BUILD, "protocols.json.tmp")
    with open(tmp, "w") as f:
        json.dump(doc, f, indent=1, sort_keys=False)
        f.write("\n")
    os.replace(tmp, os.path.join(BUILD, "protocols.json"))
    with open(os.path.join(GEN, "sources.txt"), "w") as f:
        for n in sorted(interfaces):
            f.write(f"{n} {interfaces[n]['version']} {seen[n]}\n")
        for p in skipped_files:
            f.write(f"# skipped (all duplicate): {p}\n")
    print(f"gen: {len(interfaces)} interfaces from {len(cfiles)} files, "
          f"{len(gmap)} globals ({len(globs)} incl. dups), {bad} warnings")
    return 0


def write_registry(interfaces, names, enum_meta):
    L = []
    L.append("/* generated by gen_protocols.py; do not edit */")
    L.append('#include "wlfz_meta.h"')
    for n in names:
        L.append(f"extern const struct wl_interface wlfz_{n}_interface;")
    used_enums = set()
    for n in names:
        d = interfaces[n]
        for kind in ("requests", "events"):
            for m in d[kind]:
                for a in m["args"]:
                    if a["enum"] and a["enum"] in enum_meta:
                        used_enums.add(a["enum"])
    for ek in sorted(used_enums):
        em = enum_meta[ek]
        eid = ident(ek)
        ents = em["entries"]
        if ents:
            L.append(f"static const struct wlfz_enum_entry EE_{eid}[] = {{")
            for ent in ents:
                L.append(f"\t{{{ent['value'] & 0xffffffff}u, {ent['since']}}},")
            L.append("};")
        ent_ptr = f"EE_{eid}" if ents else "NULL"
        L.append(f"static const struct wlfz_enum_meta E_{eid} = {{"
                 f'"{ek}", "{em["protocol"]}", {1 if em["bitfield"] else 0}, '
                 f"{len(ents)}, {ent_ptr}}};")
    for n in names:
        d = interfaces[n]
        for kind in ("requests", "events"):
            for m in d[kind]:
                if not m["args"]:
                    continue
                L.append(f"static const struct wlfz_arg_meta A_{n}_{kind[0]}{m['opcode']}[] = {{")
                for a in m["args"]:
                    iface = f'"{a["interface"]}"' if a["interface"] else "NULL"
                    ep = f"&E_{ident(a['enum'])}" if a["enum"] in used_enums else "NULL"
                    L.append(f'\t{{"{a["name"]}", \'{ARGTYPES[a["type"]]}\', {iface}, '
                             f'{1 if a["allow_null"] else 0}, {ep}}},')
                L.append("};")
            if d[kind]:
                L.append(f"static const struct wlfz_msg_meta M_{n}_{kind}[] = {{")
                for m in d[kind]:
                    args = f"A_{n}_{kind[0]}{m['opcode']}" if m["args"] else "NULL"
                    L.append(f'\t{{"{m["name"]}", {m["since"]}, '
                             f'{1 if m["type"] == "destructor" else 0}, {len(m["args"])}, {args}}},')
                L.append("};")
    L.append("const struct wlfz_iface_meta wlfz_ifaces[] = {")
    for n in names:
        d = interfaces[n]
        r = f"M_{n}_requests" if d["requests"] else "NULL"
        e = f"M_{n}_events" if d["events"] else "NULL"
        L.append(f'\t{{"{n}", "{d["protocol"]}", {d["version"]}, &wlfz_{n}_interface, '
                 f'{len(d["requests"])}, {r}, {len(d["events"])}, {e}}},')
    L.append("};")
    L.append(f"const int wlfz_n_ifaces = {len(names)};")
    with open(os.path.join(GEN, "wlfz_registry.c"), "w") as f:
        f.write("\n".join(L) + "\n")


def read_globals_txt(path):
    out = []
    with open(path) as f:
        for line in f:
            p = line.split()
            if len(p) == 2:
                out.append((p[0], int(p[1])))
    return out


def wire_registry(sock_path, timeout=5.0):
    """Minimal wayland client: get_registry + sync, collect globals."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect(sock_path)
    # wl_display(1).get_registry(new_id 2) ; wl_display(1).sync(new_id 3)
    s.sendall(struct.pack("<III", 1, (12 << 16) | 1, 2) + struct.pack("<III", 1, (12 << 16) | 0, 3))
    buf = b""
    globs = []
    deadline = time.time() + timeout
    while time.time() < deadline:
        chunk = s.recv(65536)
        if not chunk:
            break
        buf += chunk
        while len(buf) >= 8:
            oid, w = struct.unpack_from("<II", buf)
            size, op = w >> 16, w & 0xffff
            if len(buf) < size:
                break
            body = buf[8:size]
            buf = buf[size:]
            if oid == 2 and op == 0:
                name, slen = struct.unpack_from("<II", body)
                iface = body[8:8 + slen - 1].decode()
                off = 8 + ((slen + 3) & ~3)
                (ver,) = struct.unpack_from("<I", body, off)
                globs.append((iface, ver))
            elif oid == 3 and op == 0:
                s.close()
                return globs
            elif oid == 1 and op == 0:
                raise RuntimeError("wl_display.error during registry read")
    raise RuntimeError("timeout reading registry")


def live_globals():
    """Globals of the running compositor at $WAYLAND_DISPLAY."""
    name = os.environ.get("WAYLAND_DISPLAY", "wayland-0")
    path = name if name.startswith("/") else \
        os.path.join(os.environ.get("XDG_RUNTIME_DIR", ""), name)
    return wire_registry(path)


if __name__ == "__main__":
    sys.exit(main())

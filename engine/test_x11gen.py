#!/usr/bin/env python3
"""Tests for the `x11` op in the engine: parsing, x11gen, and the mutator
with X11 on and off (no compositor)."""
import os
import random
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from wlfz import Program, tokenize  # noqa: E402
from model import Model  # noqa: E402
from mutate import Mutator  # noqa: E402
from x11gen import X11Gen, XState, sval  # noqa: E402

PASS = FAIL = 0


def check(name, cond):
    global PASS, FAIL
    if cond:
        PASS += 1
        print("ok   %s" % name)
    else:
        FAIL += 1
        print("FAIL %s" % name)


MODEL = Model.load(os.path.join(HERE, "testdata_protocols.json"))

# parsing: x11 is an op kind, its text is kept byte for byte
src = ('x11 connect x0\nx11 create x0 w0 root 0 0 640 480 or\n'
       'x11 prop w0 WM_NAME STRING 8 s:"a b\\x00c"\nx11 msg x0 w0 _NET_WM_STATE 1 a:X 0 1 0\n')
p = Program.parse(src, strict=True)
check("x11_kind", [l.kind for l in p.lines] == ["x11"] * 4)
check("x11_roundtrip", p.serialize() == src)
check("x11_fields", p.lines[2].fields == ["prop", "w0", "WM_NAME", "STRING", "8", 's:"a b\\x00c"'])

# sval: bytes become \xHH escapes, str stays text; both tokenize as one token
check("sval_bytes", sval(b'\xff"a') == 's:"\\xff\\x22a"')
check("sval_one_token", len(tokenize("x11 prop w0 A B 8 " + sval("x y\x00z"))) == 7)

# generator: always parseable, unique window names, ops only on windows that
# exist (created earlier in the program), sane sizes
g = X11Gen(weight=6)
ok_parse = ok_names = ok_refs = ok_sizes = True
for seed in range(300):
    rng = random.Random(seed)
    prog = Program.parse("# wlfz v1\nconnect c0\n")
    for _ in range(25):
        g.mutate(prog, rng)
    text = prog.serialize()
    try:
        prog = Program.parse(text, strict=True)
    except Exception:
        ok_parse = False
        continue
    created, seen = [], set()
    for l in prog.lines:
        if l.kind != "x11":
            continue
        f = l.fields
        if f[0] == "create":
            created.append(f[2])
            seen.add(f[2])
            if not (0 <= int(f[6]) <= 65535 and 0 <= int(f[7]) <= 65535 and
                    -32768 <= int(f[4]) <= 32767):
                ok_sizes = False
        elif f[0] in ("map", "unmap", "destroy", "prop", "delprop", "configure", "focus",
                      "reparent", "convsel", "cursor", "shape") and f[1] not in seen:
            ok_refs = False
        elif f[0] in ("hidecursor", "showcursor") and f[2] not in seen | {"root"}:
            ok_refs = False
        elif f[0] == "dndtarget" and f[2] not in seen | {"none"}:
            ok_refs = False
    if len(created) != len(set(created)):
        ok_names = False
check("gen_parses", ok_parse)
check("gen_unique_names", ok_names)
check("gen_refs_defined_earlier", ok_refs)
check("gen_x11_ranges", ok_sizes)

# XState follows connect/create/destroy/disconnect
st = XState.of(Program.parse("x11 connect x0\nx11 create x0 a root 0 0 1 1\n"
                             "x11 create x0 b a 0 0 1 1\nx11 destroy a\n"))
check("xstate", st.conns == ["x0"] and st.live() == ["b"] and st.live(toplevel=True) == [])

# mutator: x11 ops appear only with an X11Gen, and the whole thing stays
# parseable through the other mutators too
base = Program.parse("# wlfz v1\nconnect c0\nbind c0 comp wl_compositor 6\n"
                     "req comp.create_surface new:surf\nroundtrip c0\n")
m_on = Mutator(MODEL, None, rng=random.Random(7), x11=X11Gen(weight=50))
m_off = Mutator(MODEL, None, rng=random.Random(7))
n_on = n_off = 0
parse_ok = True
cur = base
for _ in range(400):
    cur = m_on.mutate(cur)
    n_on += sum(1 for l in cur.lines if l.kind == "x11") > 0
    try:
        Program.parse(cur.serialize(), strict=True)
    except Exception:
        parse_ok = False
    n_off += sum(1 for l in m_off.mutate(base).lines if l.kind == "x11")
check("mutator_x11_on", n_on > 0)
check("mutator_x11_off", n_off == 0)
check("mutator_x11_parseable", parse_ok)

# input=False draws what it drew before input ops existed: the same
# programs as then (hash recorded from the generator before them)
import hashlib  # noqa: E402
texts = []
for seed in range(300):
    rng = random.Random(seed)
    prog = Program.parse("# wlfz v1\nconnect c0\n")
    g = X11Gen(weight=6)
    for _ in range(25):
        g.mutate(prog, rng)
    texts.append(prog.serialize())
check("gen_input_off_unchanged",
      hashlib.sha256("\x00".join(texts).encode()).hexdigest()[:16] == "636f7fab8c17fc3a")

# input=True: the input ops appear, parse, and refer to windows that exist
g = X11Gen(weight=6, input=True)
used = set()
ok_parse = ok_refs = ok_masks = True
for seed in range(300):
    rng = random.Random(seed)
    prog = Program.parse("# wlfz v1\nconnect c0\n")
    for _ in range(25):
        g.mutate(prog, rng)
    try:
        prog = Program.parse(prog.serialize(), strict=True)
    except Exception:
        ok_parse = False
        continue
    seen = set()
    for l in prog.lines:
        if l.kind != "x11":
            continue
        f = l.fields
        used.add(f[0])
        if f[0] == "create":
            seen.add(f[2])
            used.update("ev" for x in f if x.startswith("ev="))
        elif f[0] in ("grab", "select", "warp") and f[2] not in seen | {"root"}:
            ok_refs = False
        elif f[0] == "focus" and len(f) > 2:
            used.add("revert")
        if f[0] == "grab" and f[3] == "ptr":
            ok_masks &= all(x[3:] in ("button", "button,motion", "button,motion,enter")
                            for x in f if x.startswith("ev="))
check("gen_input_parses", ok_parse)
check("gen_input_refs", ok_refs)
check("gen_input_ptr_masks", ok_masks)
check("gen_input_ops", {"grab", "ungrab", "select", "warp", "ev", "revert"} <= used)

# kill=True: killserver / killwm appear and parse, at most MAX_KILLS
# per program; a kill the generator inserts follows a mapped toplevel of
# a live connection, and X lines it adds after a killserver reconnect
import x11gen  # noqa: E402
from x11gen import KILL_P, MAX_KILLS  # noqa: E402
g = X11Gen(weight=6, input=True, kill=True)
kinds = set()
ok_parse = ok_max = True
for seed in range(400):
    rng = random.Random(seed)
    prog = Program.parse("# wlfz v1\nconnect c0\n")
    for _ in range(40):
        g.mutate(prog, rng)
    try:
        prog = Program.parse(prog.serialize(), strict=True)
    except Exception:
        ok_parse = False
        continue
    ks = [l.fields for l in prog.lines if l.kind == "x11" and l.fields[0] in x11gen.KILL_OPS]
    kinds.update(f[0] if f[0] == "killwm" else f[0] + ":" + f[1] for f in ks)
    ok_max &= len(ks) <= MAX_KILLS
check("gen_kill_parses", ok_parse)
check("gen_kill_ops", kinds == {"killserver:kill", "killserver:segv", "killwm"})
check("gen_kill_max", ok_max)
ok_before = ok_after = True
n = 0
for seed in range(300):
    rng = random.Random(seed)
    prog = Program.parse("# wlfz v1\nconnect c0\n")
    for _ in range(rng.choice([0, 3, 25])):
        X11Gen(weight=6, input=True).mutate(prog, rng)
    x11gen.KILL_P = 1.0
    try:
        g.mutate(prog, rng)
    finally:
        x11gen.KILL_P = KILL_P
    xl = [l for l in prog.lines if l.kind == "x11"]
    at = [i for i, l in enumerate(xl) if l.fields[0] in x11gen.KILL_OPS]
    if not at:
        continue
    n += 1
    i, f = at[0], xl[at[0]].fields
    st = XState.of(Program(xl[:i]))
    mapped = {x.fields[1] for x in xl[:i] if x.fields[0] == "map"}
    if not any(w in mapped for w in st.live(toplevel=True)) or \
            (f[0] == "killwm" and f[1] not in st.conns):
        ok_before = False
    if f[0] == "killserver":
        rest = [x.fields[0] for x in xl[i + 1:]]
        if "create" in rest and "connect" not in rest[:rest.index("create")]:
            ok_after = False
check("gen_kill_inserted", n > 250)
check("gen_kill_after_mapped", ok_before)
check("gen_kill_reconnects", ok_after)
st = XState.of(Program.parse("# wlfz v1\nx11 connect x0\nx11 create x0 a root 0 0 9 9\n"
                             "x11 killserver kill\n"))
check("xstate_killserver", st.conns == [] and st.live() == [])
st = XState.of(Program.parse("# wlfz v1\nx11 connect x0\nx11 create x0 a root 0 0 9 9\n"
                             "x11 killwm x0\n"))
check("xstate_killwm", st.conns == ["x0"] and st.live() == ["a"])
# killclient: appears, at most MAX_KILLCLIENTS per program, names a
# window of a live connection, and XState drops the victim's connection
# and windows
from x11gen import KILLCLIENT_P, MAX_KILLCLIENTS  # noqa: E402
ok_kc_max = True
n_kc = 0
for seed in range(400):
    rng = random.Random(seed)
    prog = Program.parse("# wlfz v1\nconnect c0\n")
    for _ in range(40):
        g.mutate(prog, rng)
    kc = [l for l in prog.lines if l.kind == "x11" and l.fields[0] == "killclient"]
    n_kc += len(kc)
    ok_kc_max &= len(kc) <= MAX_KILLCLIENTS
check("gen_killclient", n_kc > 20)
check("gen_killclient_max", ok_kc_max)
# where the generator inserts it (later mutations may insert a
# disconnect before it)
ok_kc_ref = True
n = 0
for seed in range(300):
    rng = random.Random(seed)
    prog = Program.parse("# wlfz v1\nconnect c0\n")
    for _ in range(rng.choice([0, 3, 25])):
        X11Gen(weight=6, input=True).mutate(prog, rng)
    x11gen.KILL_P, x11gen.KILLCLIENT_P = 0.0, 1.0
    try:
        g.mutate(prog, rng)
    finally:
        x11gen.KILL_P, x11gen.KILLCLIENT_P = KILL_P, KILLCLIENT_P
    kc = [i for i, l in enumerate(prog.lines)
          if l.kind == "x11" and l.fields[0] == "killclient"]
    if not kc:
        continue
    n += 1
    f = prog.lines[kc[0]].fields
    st = XState.of(prog, upto=kc[0])
    ok_kc_ref &= f[1] in st.conns and f[2] in st.live()
check("gen_killclient_inserted", n > 250)
check("gen_killclient_refs", ok_kc_ref)
check("killclient_p_low", 0 < KILLCLIENT_P <= 0.1)
st = XState.of(Program.parse("# wlfz v1\nx11 connect x0\nx11 connect x1\n"
                             "x11 create x0 a root 0 0 9 9\nx11 create x1 b root 0 0 9 9\n"
                             "x11 killclient x1 a\n"))
check("xstate_killclient", st.conns == ["x1"] and st.live() == ["b"])
p = Program.parse("# wlfz v1\nx11 killserver kill\n")
g.reroll(random.Random(1), p, 1)
check("reroll_kill", p.lines[1].fields == ["killserver", "segv"])
# kill=False never kills, and input=True with kill=False draws what it
# drew before kill existed (hash recorded from the generator before it)
n_kill = 0
texts = []
for seed in range(300):
    for inp in (False, True):
        rng = random.Random(seed)
        prog = Program.parse("# wlfz v1\nconnect c0\n")
        gg = X11Gen(weight=6, input=inp)
        for _ in range(25):
            gg.mutate(prog, rng)
        n_kill += sum(1 for l in prog.lines if l.kind == "x11" and
                      l.fields[0] in ("killserver", "killwm"))
        if inp:
            texts.append(prog.serialize())
check("gen_kill_off", n_kill == 0)
check("gen_input_kill_off_unchanged",
      hashlib.sha256("\x00".join(texts).encode()).hexdigest()[:16] == "5d65441782000416")
check("kill_p_low", 0 < KILL_P <= 0.1)

# structure=True: the sequences appear and parse; where the generator
# inserts one, each op names a live connection and live windows
from x11gen import STRUCT_P, STRUCT_WAIT_MS  # noqa: E402


def refs_ok(prog, at, n):
    for i in range(at, at + n):
        l = prog.lines[i]
        if l.kind != "x11":
            continue
        f = l.fields
        st = XState.of(prog, upto=i, track=True)
        live = set(st.live())
        op = f[0]
        if op == "create" and f[3] in st.io:
            return False
        if op == "reparent" and f[2] in st._below(f[1]) | {f[1]}:
            return False
        if op in ("connect", "disconnect"):
            # disconnect also reaps a killed client's connection
            continue
        if op in ("sync", "msg", "selown", "killclient", "hidecursor", "showcursor",
                  "dndtarget") and f[1] not in st.conns:
            return False
        if op == "create" and (f[1] not in st.conns or f[3] not in live | {"root"}):
            return False
        if op in ("map", "unmap", "destroy", "configure", "attr", "prop", "getprop",
                  "getgeom", "cursor", "shape") and f[1] not in live:
            return False
        if op in ("hidecursor", "showcursor") and f[2] not in live | {"root"}:
            return False
        if op == "dndtarget" and f[2] not in live | {"none"}:
            return False
        if op == "reparent":
            by = [x[3:] for x in f[5:] if x.startswith("by=")]
            if f[1] not in live or f[2] not in live | {"root"} or \
                    (by and by[0] not in st.conns):
                return False
        if op == "killclient" and f[2] not in live:
            return False
    return True


gs = X11Gen(weight=6, input=True, kill=True, structure=True)
ok_parse = ok_refs = True
used = set()
n = 0
for seed in range(400):
    rng = random.Random(seed)
    prog = Program.parse("# wlfz v1\nconnect c0\n")
    for _ in range(rng.choice([0, 3, 25])):
        X11Gen(weight=6, input=True).mutate(prog, rng)
    before = len(prog.lines)
    old = [(l.kind, l.fields) for l in prog.lines]
    x11gen.KILL_P, x11gen.KILLCLIENT_P, x11gen.STRUCT_P = 0.0, 0.0, 1.0
    try:
        gs.mutate(prog, rng)
    finally:
        x11gen.KILL_P, x11gen.KILLCLIENT_P, x11gen.STRUCT_P = KILL_P, KILLCLIENT_P, STRUCT_P
    k = len(prog.lines) - before
    if k <= 0:
        continue
    n += 1
    new = [(l.kind, l.fields) for l in prog.lines]
    at = next((i for i in range(before) if old[i] != new[i]), before)
    ok_refs &= refs_ok(prog, at, k)
    for l in prog.lines[at:at + k]:
        if l.kind == "x11":
            used.add(l.fields[0])
            used.update(x for x in l.fields if x in ("save", "or=0", "or=1", "MANAGER",
                                                     "_NET_SYSTEM_TRAY_OPCODE", "_XEMBED",
                                                     "WM_NORMAL_HINTS"))
            used.update("by" for x in l.fields if x.startswith("by="))
    try:
        Program.parse(prog.serialize(), strict=True)
    except Exception:
        ok_parse = False
check("gen_struct_inserted", n > 350)
check("gen_struct_parses", ok_parse)
check("gen_struct_refs", ok_refs)
check("gen_struct_ops", {"attr", "or=0", "or=1", "reparent", "by", "save", "MANAGER",
                         "_NET_SYSTEM_TRAY_OPCODE", "_XEMBED", "WM_NORMAL_HINTS", "configure",
                         "killclient", "selown", "unmap"} <= used)
check("struct_p_low", 0 < STRUCT_P <= 0.3)
# waits: once a program has STRUCT_WAIT_MS of them, sequences add none
ok_wait = True
for seed in range(200):
    rng = random.Random(seed)
    prog = Program.parse("# wlfz v1\nconnect c0\nwait %d\n" % STRUCT_WAIT_MS)
    x11gen.STRUCT_P = 1.0
    try:
        for _ in range(5):
            X11Gen(weight=6, structure=True).mutate(prog, rng)
    finally:
        x11gen.STRUCT_P = STRUCT_P
    ok_wait &= sum(1 for l in prog.lines if l.kind == "wait") == 1
check("gen_struct_wait_budget", ok_wait)
st = XState.of(Program.parse("# wlfz v1\nx11 connect x0\nx11 create x0 a root 0 0 9 9 or\n"
                             "x11 create x0 b root 0 0 9 9\nx11 attr a or=0\n"
                             "x11 attr b or=1\n"))
check("xstate_ovr", st.ovr == {"b"})
# track=True: reparenting, cascades and save-sets
st = XState.of(Program.parse(
    "# wlfz v1\nx11 connect x0\nx11 connect x1\nx11 create x0 e root 0 0 9 9\n"
    "x11 create x1 c root 0 0 9 9\nx11 create x1 d root 0 0 9 9\n"
    "x11 create x1 k e 0 0 9 9\nx11 reparent c e 0 0 by=x0 save\n"
    "x11 reparent d e 0 0 by=x0\n"), track=True)
check("xstate_track_reparent", st.live(toplevel=True) == ["e"])
p = Program.parse("# wlfz v1\nx11 connect x0\nx11 connect x1\nx11 create x0 e root 0 0 9 9\n"
                  "x11 create x1 c root 0 0 9 9\nx11 create x1 d root 0 0 9 9\n"
                  "x11 create x1 k e 0 0 9 9\nx11 reparent c e 0 0 by=x0 save\n"
                  "x11 reparent d e 0 0 by=x0\nx11 disconnect x0\n")
st = XState.of(p, track=True)
check("xstate_track_saveset", st.conns == ["x1"] and st.live() == ["c"] and
      st.live(toplevel=True) == ["c"])
st = XState.of(p, track=False)
check("xstate_untracked", st.live() == ["c", "d", "k"])
p = Program.parse("# wlfz v1\nx11 attr a or=1\n")
gs.reroll(random.Random(1), p, 1)
check("reroll_attr", p.lines[1].fields == ["attr", "a", "or=0"])

# new X11 ops: cursor, hide/showcursor, shape, dndtarget, grab ptr cursor=,
# multi-part _NET_STARTUP_INFO_BEGIN/_NET_STARTUP_INFO, and _NET_WM_MOVERESIZE 0..11
g_all = X11Gen(weight=6, input=True)
ops_seen = set()
cur_kinds = set()
shape_kinds = set()
dnd_opts = set()
mr_dirs = set()
grab_cur = False
startup_multi = False
startup_ok = True
for seed in range(600):
    rng = random.Random(seed)
    prog = Program.parse("# wlfz v1\nconnect c0\n")
    for _ in range(35):
        g_all.mutate(prog, rng)
    xl = [l for l in prog.lines if l.kind == "x11"]
    for i, l in enumerate(xl):
        f = l.fields
        ops_seen.add(f[0])
        if f[0] == "cursor":
            cur_kinds.add(f[2])
        elif f[0] == "shape":
            shape_kinds.add(f[2])
            if f[2] in ("input", "bounding", "clip") and len(f) > 3 and f[3] in ("empty", "none"):
                shape_kinds.add(f[3])
        elif f[0] == "dndtarget":
            if f[2] == "none":
                dnd_opts.add("none")
            for tok in f[3:]:
                dnd_opts.add(tok)
        elif f[0] == "grab" and f[3] == "ptr" and any(x.startswith("cursor=") for x in f):
            grab_cur = True
        elif f[0] == "msg" and f[3] == "_NET_WM_MOVERESIZE":
            mr_dirs.add(int(f[6]))
        elif f[0] == "msg" and f[3] == "_NET_STARTUP_INFO_BEGIN":
            if i + 1 < len(xl) and xl[i + 1].fields[0] == "msg" and \
                    xl[i + 1].fields[3] == "_NET_STARTUP_INFO":
                startup_multi = True
# verify startup_info_lines produces valid 20-byte NUL-terminated chunks with ID=
for seed in range(40):
    lines = g_all.startup_info_lines(random.Random(seed), "x0", "w0")
    if len(lines) < 2:
        startup_ok = False
    chunks = []
    for k, l in enumerate(lines):
        f = l.fields
        want_atom = "_NET_STARTUP_INFO_BEGIN" if k == 0 else "_NET_STARTUP_INFO"
        if f[0] != "msg" or f[3] != want_atom or f[4] != "fmt=8" or not (f[5].startswith('s:"') and f[5].endswith('"')):
            startup_ok = False
            break
        raw = re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), f[5][3:-1]).encode("latin1")
        if k < len(lines) - 1 and len(raw) != 20:
            startup_ok = False
        if len(raw) > 20:
            startup_ok = False
        chunks.append(raw)
    joined = b"".join(chunks)
    if not joined.endswith(b"\x00") or b"ID=" not in joined[:-1]:
        startup_ok = False
check("gen_new_ops", {"cursor", "hidecursor", "showcursor", "shape", "dndtarget"} <= ops_seen)
check("gen_cursor_kinds", {"font", "pixmap", "none"} <= cur_kinds)
check("gen_shape_kinds", {"input", "bounding", "clip", "select", "empty", "none"} <= shape_kinds)
check("gen_dndtarget_opts", {"accept=0", "accept=1", "action=copy", "action=move", "action=ask",
                             "finish=0", "finish=1", "none"} <= dnd_opts)
check("gen_grab_ptr_cursor", grab_cur)
check("gen_moveresize_all_dirs", mr_dirs == set(range(12)))
check("gen_startup_info_multipart", startup_multi and startup_ok)
# reroll on cursor, shape, dndtarget
p = Program.parse("# wlfz v1\nx11 cursor w0 font 68\nx11 shape w0 input 0,0,50,50\n"
                  "x11 dndtarget x0 w0 accept=1 action=copy finish=1\n"
                  "x11 grab x0 w0 ptr cursor=none\n")
for idx in (1, 2, 3, 4):
    g_all.reroll(random.Random(idx + 7), p, idx)
check("reroll_new_ops_parse", Program.parse(p.serialize(), strict=True).serialize() == p.serialize())
# shape_snippet in structure=True
gs_shape = set()
for seed in range(200):
    rng = random.Random(seed)
    prog = Program.parse("# wlfz v1\nconnect c0\nx11 connect x0\nx11 create x0 w0 root 0 0 100 100\nx11 map w0\n")
    x11gen.KILL_P, x11gen.KILLCLIENT_P, x11gen.STRUCT_P = 0.0, 0.0, 1.0
    try:
        gs.mutate(prog, rng)
    finally:
        x11gen.KILL_P, x11gen.KILLCLIENT_P, x11gen.STRUCT_P = KILL_P, KILLCLIENT_P, STRUCT_P
    for l in prog.lines:
        if l.kind == "x11" and l.fields[0] == "shape":
            gs_shape.add(l.fields[2])
check("gen_struct_shape_snippet", {"select", "input"} <= gs_shape)

# the seeds parse
sd = os.path.join(HERE, "..", "targets", "sway", "seeds-xwl")
if os.path.isdir(sd):
    for fn in sorted(os.listdir(sd)):
        if fn.endswith(".wlfz"):
            with open(os.path.join(sd, fn)) as f:
                t = f.read()
            pp = Program.parse(t, strict=True)
            check("seed_%s" % fn[:-5], pp.serialize() == t and
                  any(l.kind == "x11" for l in pp.lines) and
                  not re.search(r"\bDISPLAY\b", t))

print("%d passed, %d failed" % (PASS, FAIL))
sys.exit(1 if FAIL else 0)

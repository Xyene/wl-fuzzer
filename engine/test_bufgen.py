#!/usr/bin/env python3
"""Tests for engine/bufgen.py (failing-upload buffers) and its mutator hook,
without a compositor."""
import hashlib
import os
import random
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from wlfz import Program, names_defined, names_used  # noqa: E402
from model import Model, State, Obj  # noqa: E402
from mutate import Mutator  # noqa: E402
import bufgen  # noqa: E402
from bufgen import UploadFailGen, RGB565, BGR565, _plain_surfaces  # noqa: E402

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
# what sway advertises (targets/sway/globals.txt), for the roles the test
# model has no globals for
SWAY = {"wl_compositor": 6, "wl_subcompositor": 1, "wl_shm": 2, "xdg_wm_base": 5,
        "wl_seat": 9, "wl_output": 4, "zwlr_layer_shell_v1": 5, "wp_viewporter": 1,
        "zwp_input_method_manager_v2": 1, "zwp_text_input_manager_v3": 1,
        "zwlr_virtual_pointer_manager_v1": 2}


def verify(lines):
    """Walk a snippet: names defined before use, the buffers' layout, and
    every commit's viewport source inside the attached buffer.
    Returns (problems, stats)."""
    probs = []
    defined = set()
    bufs = {}        # name -> (w, h, good)
    pool_size = {}
    attached = {}    # surface -> buffer name or None
    src = {}         # viewport -> (x, y, w, h) or None
    vp_of = {}       # viewport -> surface
    stats = {"bad_commits": 0, "good_commits": 0, "mixed_surfaces": 0}
    kinds = {}       # surface -> set of committed buffer kinds
    pending = {}     # surface -> buffer attached since its last commit
    for ln in lines:
        f = ln.fields
        if ln.kind == "connect":
            continue
        for nm in names_used(ln):
            if nm not in defined:
                probs.append("undefined %s in %s" % (nm, ln.render()))
        for tok in f[1:]:
            for ref in re.findall(r"\$ev!?:([A-Za-z0-9_]+)\.", tok):
                if ref not in defined:
                    probs.append("undefined $ev host %s" % ref)
        for nm in names_defined(ln):
            if nm in defined:
                probs.append("%s defined twice" % nm)
        defined.update(names_defined(ln))
        if ln.kind != "req":
            continue
        host, _, meth = f[0].partition(".")
        args = f[1:]
        if meth == "create_pool":
            pool_size[args[0][4:]] = int(args[2][2:])
            if int(args[1].split(":")[2]) != pool_size[args[0][4:]]:
                probs.append("pool fd size != pool size")
        elif meth == "create_buffer":
            off, w, h, stride = (int(a[2:]) for a in args[1:5])
            fmt = int(args[5][2:])
            good = stride % 4 == 0
            if not good and (fmt not in (RGB565, BGR565) or w % 2 == 0 or stride != 2 * w):
                probs.append("bad buffer is not odd-width 16-bit: %s" % ln.render())
            if stride < w * (2 if fmt in (RGB565, BGR565) else 4):
                probs.append("stride too small: %s" % ln.render())
            if off % 4096 or off + stride * h > pool_size.get(host, 0):
                probs.append("buffer outside its pool: %s" % ln.render())
            bufs[args[0][4:]] = (w, h, good)
        elif meth == "get_viewport":
            vp_of[args[0][4:]] = args[1][2:]
            src[args[0][4:]] = None
        elif meth == "set_source":
            v = tuple(float(a[2:]) for a in args)
            src[host] = None if v[0] == -1 else v
        elif meth == "attach":
            pending[host] = None if args[0] == "o:null" else args[0][2:]
        elif meth == "commit" and host in pending:
            attached[host] = pending.pop(host)
            b = attached[host]
            if b is not None:
                stats["good_commits" if bufs[b][2] else "bad_commits"] += 1
                kinds.setdefault(host, set()).add(bufs[b][2])
        if meth == "commit":
            for vp, s in vp_of.items():
                if s != host or src.get(vp) is None or attached.get(host) is None:
                    continue
                x, y, w, h = src[vp]
                bw, bh, _ = bufs[attached[host]]
                if x + w > bw or y + h > bh:
                    probs.append("viewport source outside buffer at %s" % ln.render())
    stats["mixed_surfaces"] = sum(1 for k in kinds.values() if len(k) == 2)
    return probs, stats


rng = random.Random(1)
gen = UploadFailGen(weight=4, globals=SWAY)
roles_seen = set()
probs_all = []
bad_total = good_total = mixed_total = 0
subs = vps = nine = on_surf = 0
for i in range(600):
    st = State()
    if i % 3:
        st.clients.add("c0")
    lines = gen.snippet(rng, st, "u%d_" % i)
    text = "\n".join(l.render() for l in lines)
    for r, mark in (("toplevel", "get_toplevel"), ("popup", "get_popup"),
                    ("layer", "get_layer_surface"), ("cursor", "set_cursor"),
                    ("im_popup", "get_input_popup_surface")):
        if mark in text and (r != "toplevel" or "get_popup" not in text and
                             "set_cursor" not in text and "get_input_popup" not in text):
            roles_seen.add(r)
    subs += "get_subsurface" in text
    vps += "get_viewport" in text
    p, s = verify(lines)
    probs_all += p
    bad_total += s["bad_commits"] > 0
    good_total += s["good_commits"] > 0
    mixed_total += s["mixed_surfaces"] > 0
    # parses back as a program
    prog = Program.parse("# wlfz v1\n" + ("" if "connect" in text.split("\n")[0] else "connect c0\n") + text + "\n", strict=True)
    if prog.serialize().count("\n") < len(lines):
        probs_all.append("parse lost lines")
check("bufgen_roles", roles_seen == set(bufgen.ROLES))
check("bufgen_names_layout_viewport", not probs_all)
if probs_all:
    print("\n".join(sorted(set(probs_all))[:20]))
check("bufgen_bad_every_snippet", bad_total == 600)
check("bufgen_good_every_snippet", good_total == 600)
check("bufgen_good_and_bad_on_one_surface", mixed_total == 600)
check("bufgen_subsurfaces", 100 < subs < 400)
check("bufgen_viewports", 150 < vps < 450)

# only the roles whose globals exist: the test model has no layer shell,
# input method, viewporter or virtual pointer
small = UploadFailGen(weight=4, globals=MODEL.globals)
check("bufgen_roles_by_globals", set(small.roles()) == {"toplevel", "popup"})
check("bufgen_no_shm_no_roles", UploadFailGen(globals={"wl_compositor": 6}).roles() == [])

# the mutator hook: a zero weight is never drawn and leaves the other
# mutators' draws alone, so campaigns without the flag generate the same
# programs
BASE = Program.parse(open(os.path.join(HERE, "..", "client", "examples",
                                       "xdg_toplevel_shm.wlfz")).read())
# sha256 of the 300 programs the other mutators make from this seed
# (m_upload_fail never draws at weight 0; a change to them changes it)
BEFORE = "6d724d1d75d22c19f505fe3f063cc31c2dedc2be110b388ee9c6a9139251533d"
for upload in (None, UploadFailGen(weight=0, globals=MODEL.globals)):
    m = Mutator(MODEL, None, corpus=[], rng=random.Random(7), upload=upload)
    h = hashlib.sha256("\n".join(m.mutate(BASE).serialize()
                                 for _ in range(300)).encode()).hexdigest()
    check("bufgen_weight0_same_programs_%s" % ("none" if upload is None else "w0"),
          h == BEFORE)

m = Mutator(MODEL, None, corpus=[], rng=random.Random(3),
            upload=UploadFailGen(weight=4, globals=MODEL.globals))
hits = surf_mode = 0
for _ in range(300):
    child = BASE.copy()
    m.m_upload_fail(child)
    t = child.serialize()
    if "u:%d" % RGB565 in t or "u:%d" % BGR565 in t:
        hits += 1
    # the existing-surface mode attaches to a surface the seed made
    if re.search(r"req (?!u\d+_)\w+\.attach o:u\d+_b", t):
        surf_mode += 1
    p, _ = verify([l for l in child.lines if l.is_op])
    probs_all += [x for x in p if "undefined" in x]
check("bufgen_mutator_inserts", hits == 300)
check("bufgen_mutator_existing_surface", 40 < surf_mode < 200)
check("bufgen_mutator_names", not probs_all)

# existing-surface mode skips surfaces a smaller or odd-width buffer would
# make a protocol error on, and a new client never reuses a later one
P = Program.parse("""# wlfz v1
connect c0
req comp.create_surface new:a
req comp.create_surface new:b
req comp.create_surface new:c
req comp.create_surface new:d
req a.attach o:buf i:0 i:0
req b.attach o:buf i:0 i:0
req b.attach o:null i:0 i:0
req c.attach o:buf i:0 i:0
req c.set_buffer_scale i:2
req d.attach o:buf i:0 i:0
req vpr.get_viewport new:v o:d
""")
check("bufgen_plain_surfaces", _plain_surfaces(P.lines) == {"a"})
st = State()
st.clients.add("c0")
conn = set()
for i in range(200):
    for l in gen.snippet(rng, st, "u%d_" % i, taken={"c0", "c1", "c2"}):
        if l.kind == "connect":
            conn.add(l.fields[0])
check("bufgen_free_client", conn == {"c3"})

st_doomed = State()
st_doomed.clients.add("c0")
st_doomed.doomed.add("c0")
# with c0 doomed and c1..c3 taken, snippet emits nothing rather than dead c0 ops
check("bufgen_skips_all_doomed",
      gen.snippet(rng, st_doomed, "ud_", taken={"c0", "c1", "c2", "c3"}) == [])
# with c1 free and c0 doomed, snippet connects c1 instead of reusing doomed c0
sn_d = gen.snippet(rng, st_doomed, "ud2_", taken={"c0", "c2", "c3"})
check("bufgen_prefers_free_over_doomed",
      bool(sn_d) and sn_d[0].kind == "connect" and sn_d[0].fields == ["c1"])

print("\n%d passed, %d failed" % (PASS, FAIL))
sys.exit(1 if FAIL else 0)

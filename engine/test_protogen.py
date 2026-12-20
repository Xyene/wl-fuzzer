#!/usr/bin/env python3
"""Tests for engine/protogen.py (multi-step protocol flows) and its mutator
hook, without a compositor: every flow parses, defines each name before
using it, uses only clients and X connections the program leaves free,
only binds globals the compositor has, and (with sway's input) every ctl
command passes sway's ctl policy."""
import os
import random
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.append(REPO)

from wlfz import Program, names_defined, names_used  # noqa: E402
from model import Model, analyze  # noqa: E402
from mutate import Mutator, prune_dangling  # noqa: E402
import protogen  # noqa: E402
from protogen import ProtoGen  # noqa: E402

PASS = FAIL = 0


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print("ok   %s" % name)
    else:
        FAIL += 1
        print("FAIL %s  %s" % (name, detail))


def sway_globals():
    out = {}
    for ln in open(os.path.join(REPO, "targets", "sway", "globals.txt")):
        p = ln.split()
        if len(p) == 2:
            out[p[0]] = int(p[1])
    return out


try:
    import targets
    from targets.sway import protocmds
    ALLOW = [re.compile("^(%s)$" % p) for p in targets.ctl_policy_regexes(targets.load("sway"))]
    INPUT = protocmds.cmd
except Exception as e:          # no target package: a stand-in
    print("note: sway target not importable (%s); no policy check" % e)
    ALLOW = None

    def INPUT(action, *a):
        return "input %s" % action

GL = sway_globals()
MODEL = Model.load(os.path.join(HERE, "testdata_protocols.json"))


def verify(lines, free, xfree, gl=None):
    """Problems of one snippet."""
    gl = GL if gl is None else gl
    probs = []
    defined = set()
    text = "\n".join(l.render() for l in lines)
    prog = Program.parse("# wlfz v1\n" + text + "\n")
    if len([l for l in prog.lines if l.is_op]) != len(lines):
        probs.append("reparse")
    for ln in prog.lines:
        if not ln.is_op:
            continue
        f = ln.fields
        if ln.kind in ("connect", "disconnect", "roundtrip", "dispatch", "sendsize", "bind"):
            if f[0] not in free:
                probs.append("client %s not free" % f[0])
        if ln.kind == "bind" and f[2].split("@")[0] not in gl:
            probs.append("global %s" % f[2])
        if ln.kind == "x11":
            for t in f[1:3]:
                if re.match(r"^x[0-3]$", t) and t not in xfree:
                    probs.append("x11 conn %s not free" % t)
        if ln.kind == "ctl" and ALLOW is not None:
            cmd = ln.fields[0][1:-1]
            if not any(a.match(cmd) for a in ALLOW):
                probs.append("ctl denied: %s" % cmd)
        for nm in names_used(ln):
            if nm not in defined:
                probs.append("use before def: %s in %s" % (nm, ln.raw if ln.raw else f))
        for nm in names_defined(ln):
            if nm in defined and ln.kind != "connect":
                probs.append("defined twice: %s" % nm)
        defined.update(names_defined(ln))
        if ln.kind == "req" and ln.fields[0].endswith(".set_actions") and "offer" in ln.fields[0]:
            acts, pref = int(f[1][2:]), int(f[2][2:])
            if pref and not pref & acts:
                probs.append("preferred action not offered: %s" % ln.render())
    return probs


def main():
    g = ProtoGen(weight=2, globals=GL, input=INPUT, x11=True)
    kinds = [k for k, _ in g.kinds()]
    check("all kinds available with sway globals, input and X11",
          sorted(kinds) == sorted(k[0] for k in protogen.KINDS), kinds)
    check("no input: no input kinds",
          sorted(k for k, _ in ProtoGen(2, GL, None, True).kinds())
          == ["fixes", "outmgr", "secctx", "shmfd", "vkmap", "wlr_mgr"])
    check("no X11: no X11 kinds",
          not {"xsel", "xdnd"} & {k for k, _ in ProtoGen(2, GL, INPUT, False).kinds()})
    gx = ProtoGen(weight=2, globals=GL, input=INPUT, x11=True, xfer=True, kill=True)
    xkinds = [k for k, _ in gx.kinds()]
    check("xfer: its kinds too", sorted(xkinds) == sorted(
        k[0] for k in protogen.KINDS + protogen.XFER_KINDS), xkinds)
    check("xfer: xseat needs two X connections",
          "xseat" not in {k for k, _ in gx.kinds(4, 1)} and "xfer" in {k for k, _ in gx.kinds(4, 1)})
    check("xfer without X11: none of its kinds",
          not {k[0] for k in protogen.XFER_KINDS} &
          {k for k, _ in ProtoGen(2, GL, INPUT, False, xfer=True).kinds()})
    for kind in xkinds:
        gen = gx if kind in {k[0] for k in protogen.XFER_KINDS} else g
        bad = []
        sizes = []
        for seed in range(150):
            rng = random.Random(seed)
            free = ["c1", "c2", "c3"]
            lines = gen.snippet(rng, kind, "p0_", free, ["x2", "x3"])
            sizes.append(len(lines))
            p = verify(lines, free, ["x2", "x3"])
            if p:
                bad.append((seed, p[:3]))
        check("%s: 150 flows valid (%d-%d ops)" % (kind, min(sizes), max(sizes)), not bad, bad[:2])

    # the mutator hook: insertion into a program, fresh clients and prefix
    base = Program.parse(
        "# wlfz v1\nconnect c0\nbind c0 comp wl_compositor 6\n"
        "req comp.create_surface new:p0_s\nroundtrip c0\nx11 connect x0\n")
    for gen in (g, gx):
        m_proto_fresh(gen, base)
    # weight 0 changes no draws
    a = Mutator(MODEL, rng=random.Random(7))
    b = Mutator(MODEL, rng=random.Random(7), proto=ProtoGen(0, GL, INPUT, True))
    pa, pb = base.copy(), base.copy()
    for _ in range(30):
        pa = a.mutate(pa)
        pb = b.mutate(pb)
    check("weight 0 draws what no generator draws", pa.serialize() == pb.serialize())
    xdnd_and_xsel_checks(g, gx)
    gpu_proto_checks()
    shmfd_checks()
    model_name_checks()
    print("%d passed, %d failed" % (PASS, FAIL))
    return 1 if FAIL else 0


def gpu_proto_checks():
    gpu_gl = dict(GL)
    gpu_gl.update({
        "zwp_linux_dmabuf_v1": 5,
        "wp_linux_drm_syncobj_manager_v1": 1,
        "wp_color_manager_v1": 2,
    })
    gg = ProtoGen(weight=2, globals=gpu_gl, input=None, x11=False, dmabuf=True)
    gkinds = {k for k, _ in gg.kinds()}
    check("gpu_kinds_enabled_when_globals_present",
          {"dmabuf", "syncobj", "colorman"} <= gkinds, sorted(gkinds))
    valid_fourccs = {f for f, _, _ in protogen.DMABUF_FORMATS}
    valid_mods = set(protogen.DMABUF_MODS) | set(protogen.DMABUF_BAD_MODS)
    for kind in ("dmabuf", "syncobj", "colorman"):
        bad = []
        sizes = []
        saw_udmabuf = False
        for seed in range(150):
            lines = gg.snippet(random.Random(seed), kind, "p0_", ["c1", "c2"], [])
            sizes.append(len(lines))
            p = verify(lines, ["c1", "c2"], [], gl=gpu_gl)
            if p:
                bad.append((seed, p[:3]))
            for ln in lines:
                if ln.kind != "req":
                    continue
                if ln.fields[0].endswith(".add") and len(ln.fields) == 7:
                    if ln.fields[1].startswith("h:udmabuf:"):
                        saw_udmabuf = True
                    mod = (int(ln.fields[5][2:]), int(ln.fields[6][2:]))
                    if mod not in valid_mods:
                        bad.append((seed, "bad modifier %r" % (mod,)))
                elif ln.fields[0].endswith((".create", ".create_immed")) and kind == "dmabuf":
                    fmt = int(ln.fields[-2][2:])
                    if fmt not in valid_fourccs:
                        bad.append((seed, "bad fourcc 0x%x" % fmt))
                elif ln.fields[0].endswith(".set_primaries_named"):
                    if int(ln.fields[1][2:]) not in (1, 6):
                        bad.append((seed, "bad primaries %s" % ln.fields[1]))
                elif ln.fields[0].endswith(".set_tf_named"):
                    if int(ln.fields[1][2:]) not in (1, 2, 5, 11, 14):
                        bad.append((seed, "bad tf %s" % ln.fields[1]))
        check("gpu %s: 150 flows valid (%d-%d ops)" % (kind, min(sizes), max(sizes)),
              not bad, bad[:2])
        if kind == "dmabuf":
            check("gpu dmabuf emits udmabuf when enabled", saw_udmabuf)
        if kind == "syncobj":
            # syncobj=False: never emits h:syncobj or syncobj_signal
            no_so = all(
                not any("h:syncobj" in ln.render() or ln.kind == "syncobj_signal"
                        for ln in gg.snippet(random.Random(seed), "syncobj", "p0_", ["c1"], []))
                for seed in range(60))
            check("gpu syncobj disabled without syncobj=True", no_so)

    # Detailed dmabuf two-stage checks: ~90% udmabuf, async create attaches
    # created buffer, 3-plane YU12, and all 7 Stage 2 mutations covered.
    dm_udma = 0
    dm_async_attached = 0
    dm_async_total = 0
    dm_3plane = 0
    dm_stage2 = {
        "plane_gap": False, "offset_stride_limit": False, "modifier": False,
        "size_mismatch": False, "destroy_committed": False, "swap_shm": False,
        "viewport_transform": False, "clean": False,
    }
    for seed in range(300):
        lines = gg.snippet(random.Random(seed), "dmabuf", "p0_", ["c1", "c2"], [])
        txt = "\n".join(l.render() for l in lines)
        if "p0_bp0.add h:udmabuf:" in txt:
            dm_udma += 1
        if "p0_bp0.create " in txt:
            dm_async_total += 1
            if ("name p0_dbuf0 o:$ev:p0_bp0.created.0" in txt
                    and "p0_dw.attach o:p0_dbuf0" in txt
                    and "p0_dw.damage_buffer " in txt):
                dm_async_attached += 1
        if "u:842093913 " in txt and "p0_bp0.add " in txt and " u:2 u:0 " in txt:
            dm_3plane += 1
        if "p0_bp1.add " in txt and any(
                re.search(r"p0_bp1\.add \S+ u:[234] ", txt)
                or txt.count("p0_bp1.add ") == 1 and "p0_bp1.add " in txt and " u:1 " in txt
                for _ in (0,)):
            dm_stage2["plane_gap"] = True
        if "p0_bp1.add " in txt and ("u:4294963200" in txt or " u:0 u:0 u:0 " in txt
                                     or re.search(r"p0_bp1\.add \S+ u:0 u:4096 ", txt)):
            dm_stage2["offset_stride_limit"] = True
        if any("u:%d u:%d" % m in txt for m in protogen.DMABUF_BAD_MODS):
            dm_stage2["modifier"] = True
        if "p0_bp1.create " in txt and ("i:0 " in txt or "i:-1 " in txt):
            dm_stage2["size_mismatch"] = True
        if ("p0_dbuf0.destroy\nroundtrip c1\nreq p0_dw.damage_buffer" in txt):
            dm_stage2["destroy_committed"] = True
        if "new:p0_sbuf " in txt:
            dm_stage2["swap_shm"] = True
        if "p0_dw.set_buffer_transform " in txt and "p0_vp.set_destination " in txt:
            dm_stage2["viewport_transform"] = True
        if ("p0_bp0.add h:udmabuf:" in txt and "p0_bp1" not in txt
                and "p0_sbuf" not in txt and "p0_dw.set_buffer_transform" not in txt
                and "p0_dbuf0.destroy\nroundtrip c1\nreq p0_dw.damage_buffer" not in txt):
            dm_stage2["clean"] = True
    check("gpu dmabuf: ~90%% uses h:udmabuf (%d/300)" % dm_udma,
          245 <= dm_udma <= 290, dm_udma)
    check("gpu dmabuf: every async create names & attaches created buffer (%d/%d)"
          % (dm_async_attached, dm_async_total),
          dm_async_total > 100 and dm_async_attached == dm_async_total,
          (dm_async_attached, dm_async_total))
    check("gpu dmabuf: 3-plane YU12 emitted (%d/300)" % dm_3plane, dm_3plane >= 10, dm_3plane)
    check("gpu dmabuf: all 7 Stage 2 mutations + clean covered",
          all(dm_stage2.values()), dm_stage2)

    # Without explicit sync advertised, syncobj kind is never available
    no_es_gl = dict(gpu_gl)
    no_es_gl.pop("wp_linux_drm_syncobj_manager_v1")
    gg_no_es = ProtoGen(weight=2, globals=no_es_gl, input=INPUT, x11=False,
                        dmabuf=True, syncobj=True)
    check("syncobj_absent_without_global",
          "syncobj" not in {k for k, _ in gg_no_es.kinds()} and not gg_no_es.syncobj)

    # With explicit sync advertised and syncobj=True: verify all flows
    gg_so = ProtoGen(weight=2, globals=gpu_gl, input=INPUT, x11=False,
                     dmabuf=True, syncobj=True)
    so_bad = []
    cov_flags = {
        "signalled": False, "signal_later": False, "invalid_fd": False,
        "same_tl": False, "queued": False, "udmabuf": False, "cursor": False,
        "destroy_surf": False, "destroy_tl": False, "destroy_so": False,
        "destroy_client": False,
    }
    n_invalid = 0
    for seed in range(200):
        lines = gg_so.snippet(random.Random(seed), "syncobj", "p0_", ["c1", "c2"], [])
        p = verify(lines, ["c1", "c2"], [], gl=gpu_gl)
        if p:
            so_bad.append((seed, p[:3]))
        txt = "\n".join(l.render() for l in lines)
        if re.search(r"h:syncobj:\d+", txt):
            cov_flags["signalled"] = True
        if "syncobj_signal " in txt:
            cov_flags["signal_later"] = True
        if re.search(r"import_timeline \S+ h:(?:shm:|devnull)", txt):
            cov_flags["invalid_fd"] = True
            n_invalid += 1
        if "h:udmabuf:" in txt:
            cov_flags["udmabuf"] = True
        if ".set_cursor " in txt:
            cov_flags["cursor"] = True
        if "\ndisconnect c1" in txt:
            cov_flags["destroy_client"] = True
        if "p0_qb1" in txt:
            cov_flags["queued"] = True
        # Same timeline for acquire and release: set_acquire_point & set_release_point share tl
        acq_tls = set(re.findall(r"\.set_acquire_point o:(\S+)", txt))
        rel_tls = set(re.findall(r"\.set_release_point o:(\S+)", txt))
        if acq_tls & rel_tls:
            cov_flags["same_tl"] = True
        if "p0_wb1" in txt and "syncobj_signal" not in txt:
            if "p0_sw.destroy" in txt and "p0_tl_a.destroy" not in txt.split("p0_sw.destroy")[0]:
                cov_flags["destroy_surf"] = True
            if "p0_tl_a.destroy" in txt and "p0_sw.destroy" in txt.split("p0_tl_a.destroy", 1)[1]:
                cov_flags["destroy_tl"] = True
            if "p0_so.destroy" in txt and "p0_sw.destroy" not in txt:
                cov_flags["destroy_so"] = True
    check("gpu syncobj (real): 200 flows valid", not so_bad, so_bad[:2])
    check("gpu syncobj (real): all required flows covered",
          all(cov_flags.values()), cov_flags)
    check("gpu syncobj (real): invalid fds kept as small share",
          5 <= n_invalid <= 55, n_invalid)

    import mutate as mut_mod
    a = lambda n, t, i=None: {"name": n, "type": t, "interface": i}
    dm = Model({"interfaces": {
        "zwp_linux_buffer_params_v1": {"version": 5, "events": [], "requests": [
            {"name": "add", "since": 1, "args": [
                a("fd", "fd"), a("plane_idx", "uint"), a("offset", "uint"),
                a("stride", "uint"), a("modifier_hi", "uint"), a("modifier_lo", "uint")]},
            {"name": "create", "since": 1, "args": [
                a("width", "int"), a("height", "int"), a("format", "uint"), a("flags", "uint")]}]},
        "wp_linux_drm_syncobj_surface_v1": {"version": 1, "events": [], "requests": [
            {"name": "set_acquire_point", "since": 1, "args": [
                a("timeline", "object", "wp_linux_drm_syncobj_timeline_v1"),
                a("point_hi", "uint"), a("point_lo", "uint")]}]},
        "wp_linux_drm_syncobj_timeline_v1": {"version": 1, "events": [], "requests": []},
        "wp_image_description_creator_params_v1": {"version": 2, "events": [], "requests": [
            {"name": "set_mastering_luminance", "since": 1, "args": [
                a("min_lum", "uint"), a("max_lum", "uint")]}]},
    }, "globals": {"zwp_linux_dmabuf_v1": 5}})
    m = Mutator(dm, rng=random.Random(3))
    prog = Program.parse("# wlfz v1\nconnect c0\n")
    st = analyze(prog, dm)
    host_bp = type("O", (), {"name": "bp", "client": "c0", "iface": "zwp_linux_buffer_params_v1",
                             "version": 5})()
    add_req = dm.iface("zwp_linux_buffer_params_v1").req_by_name["add"]
    cr_req = dm.iface("zwp_linux_buffer_params_v1").req_by_name["create"]
    mods_ok = all(
        int(l.fields[5][2:]) in (0, 0x00ffffff)
        and int(l.fields[6][2:]) in (0, 0xffffffff)
        and int(l.fields[2][2:]) < 4
        for l in (m._build_request_line(host_bp, add_req, st, prog) for _ in range(30))
    )
    fmts_ok = all(
        int(l.fields[3][2:]) in set(mut_mod.DRM_FORMATS)
        and int(l.fields[1][2:]) in set(mut_mod.DMABUF_DIMS)
        for l in (m._build_request_line(host_bp, cr_req, st, prog) for _ in range(30))
    )
    check("mutator_dmabuf_realistic_args", mods_ok and fmts_ok, (mods_ok, fmts_ok))

    # Mutator.m_dmabuf_mutate: each of the 7 single-change mutations works on a
    # valid dmabuf program and parses cleanly without dangling references.
    full_dm = Model.load(os.path.join(REPO, "client", "build", "protocols.json"))
    full_dm.globals = dict(gpu_gl)
    m_dma = Mutator(full_dm, rng=random.Random(11), dmabuf=True)
    seed_prog = Program.parse(
        "# wlfz v1\nconnect c0\n"
        "bind c0 comp wl_compositor 6\n"
        "bind c0 shm wl_shm 1\n"
        "bind c0 dma zwp_linux_dmabuf_v1 5\n"
        "req comp.create_surface new:s0\n"
        "req shm.create_pool new:pool0 h:shm:262144:80 i:262144\n"
        "req dma.create_params new:bp0\n"
        "req bp0.add h:udmabuf:16384:55 u:0 u:0 u:256 u:0 u:0\n"
        "req bp0.create i:64 i:64 u:875713089 u:0\n"
        "roundtrip c0\n"
        "name dbuf0 o:$ev:bp0.created.0\n"
        "req bp0.destroy\n"
        "req s0.attach o:dbuf0 i:0 i:0\n"
        "req s0.damage_buffer i:0 i:0 i:64 i:64\n"
        "req s0.commit\n"
        "roundtrip c0\n"
        "req dbuf0.destroy\n"
    )
    mut_ok = []
    for mk in mut_mod.DMABUF_MUTATIONS:
        cp = seed_prog.copy()
        m_dma.m_dmabuf_mutate(cp, kind=mk)
        changed = cp.serialize() != seed_prog.serialize()
        dangling = prune_dangling(cp, full_dm)
        reparsed = Program.parse(cp.serialize())
        mut_ok.append((mk, changed and dangling == 0 and len(reparsed.lines) == len(cp.lines)))
    check("mutator_m_dmabuf_mutate_all_7", all(ok for _, ok in mut_ok), mut_ok)
    # Disabled when dmabuf=False
    m_off = Mutator(full_dm, rng=random.Random(11), dmabuf=False)
    cp_off = seed_prog.copy()
    m_off.m_dmabuf_mutate(cp_off, kind="modifier")
    check("mutator_m_dmabuf_mutate_disabled_without_dmabuf",
          cp_off.serialize() == seed_prog.serialize())


def xdnd_and_xsel_checks(g, gx):
    dnd_features = set()
    for seed in range(200):
        lines = gx.snippet(random.Random(seed), "xdnd", "p0_", ["c1", "c2"], ["x2", "x3"])
        txt = "\n".join(l.render() for l in lines)
        if "x11 dndtarget " in txt:
            dnd_features.add("dndtarget")
        if "zwlr_virtual_pointer_manager_v1" in txt:
            dnd_features.add("vptr")
        if "accept=0" in txt:
            dnd_features.add("accept0")
        if "accept=1" in txt:
            dnd_features.add("accept1")
        if "finish=0" in txt:
            dnd_features.add("finish0")
        if "finish=1" in txt:
            dnd_features.add("finish1")
        for act in ("copy", "move", "ask", "private", "none"):
            if "action=" + act in txt:
                dnd_features.add("action:" + act)
        if txt.count(".offer ") >= 4:
            dnd_features.add("many_mimes")
        if "x11 destroy " in txt:
            dnd_features.add("destroy")
        if "x11 killclient " in txt:
            dnd_features.add("killclient")
    check("xdnd covers dndtarget, vptr, actions, >3 mimes, destroy and killclient",
          {"dndtarget", "vptr", "accept0", "accept1", "finish0", "finish1",
           "action:copy", "action:move", "action:ask", "action:private", "action:none",
           "many_mimes", "destroy", "killclient"} <= dnd_features,
          sorted(dnd_features))

    xsel_features = set()
    for seed in range(150):
        lines = g.snippet(random.Random(seed), "xsel", "p0_", ["c1", "c2"], ["x2", "x3"])
        txt = "\n".join(l.render() for l in lines)
        if "x11 selown " in txt and ".set_selection " in txt:
            xsel_features.add("takeover_clip")
        if "x11 selown " in txt and ".set_selection " in txt and "PRIMARY" in txt:
            xsel_features.add("takeover_prim")
        if "x11 convsel " in txt:
            xsel_features.add("convsel")
        if ".receive " in txt:
            xsel_features.add("wl_receive")
        if txt.count("x11 selown ") >= 2:
            xsel_features.add("x_reclaim")
    check("xsel covers bidirectional Wayland/X11 selection takeover",
          {"takeover_clip", "takeover_prim", "convsel", "wl_receive", "x_reclaim"} <= xsel_features,
          sorted(xsel_features))


def m_proto_fresh(g, base):
    tag = " (xfer)" if g.xfer else ""
    mut = Mutator(MODEL, rng=random.Random(1), proto=g)
    for i in range(60):
        prog = base.copy()
        mut.rng = random.Random(i)
        mut.m_proto(prog)
        ops = [l for l in prog.lines if l.is_op]
        if len(ops) == 5:
            check("m_proto inserted something (%d)" % i, False)
            break
        defs = [n for l in ops for n in names_defined(l)]
        dup = {n for n in defs if defs.count(n) > 1 and not n.endswith(("_display", "_registry"))}
        conns = [l.fields[0] for l in ops if l.kind == "connect"]
        if dup or len(conns) != len(set(conns)):
            check("m_proto keeps names and clients fresh (%d)" % i, False, dup)
            break
        if prune_dangling(prog, MODEL):
            check("m_proto: nothing dangling (%d)" % i, False)
            break
        analyze(prog, MODEL)
    else:
        check("m_proto: 60 insertions with fresh clients and names, nothing dangling" + tag, True)


def shmfd_checks():
    gpu_gl = dict(GL)
    gpu_gl["wp_color_manager_v1"] = 2
    g_shm = ProtoGen(weight=2, globals=gpu_gl, input=INPUT, x11=False)
    shm_bad = []
    saw = set()
    for seed in range(150):
        lines = g_shm.snippet(random.Random(seed), "shmfd", "p0_", ["c1", "c2"], [])
        p = verify(lines, ["c1", "c2"], [], gl=gpu_gl)
        if p:
            shm_bad.append((seed, p[:3]))
        txt = "\n".join(l.render() for l in lines)
        if ".create_pool" in txt:
            saw.add("pool")
        if ".keymap" in txt:
            saw.add("keymap")
        if ".set_gamma" in txt:
            saw.add("gamma")
        if ".set_icc_file" in txt:
            saw.add("icc")
        if "fd_trunc " in txt:
            saw.add("trunc")
        if "fd_grow " in txt:
            saw.add("grow")
        if "fd_write " in txt:
            saw.add("write")
        if "fd_close " in txt:
            saw.add("close")
    check("proto_shmfd_150_valid", not shm_bad, shm_bad[:2])
    check("proto_shmfd_all_targets_and_ops",
          saw == {"pool", "keymap", "gamma", "icc", "trunc", "grow", "write", "close"},
          sorted(saw))


def model_name_checks():
    # the model learns names given by `name`
    prog = Program.parse(
        "# wlfz v1\nconnect c0\nbind c0 seat wl_seat 9\nbind c0 ddm wl_data_device_manager 3\n"
        "req ddm.get_data_device new:dd o:seat\nroundtrip c0\nname off o:$ev:dd.enter.4\n")
    a = lambda n, t, i=None: {"name": n, "type": t, "interface": i}
    dm = Model({"interfaces": {
        "wl_seat": {"version": 9, "requests": [], "events": []},
        "wl_data_device_manager": {"version": 3, "events": [], "requests": [
            {"name": "get_data_device", "args": [a("id", "new_id", "wl_data_device"),
                                                 a("seat", "object", "wl_seat")]}]},
        "wl_data_device": {"version": 3, "requests": [], "events": [
            {"name": "enter", "args": [a("serial", "uint"), a("surface", "object", "wl_surface"),
                                       a("x", "fixed"), a("y", "fixed"),
                                       a("id", "object", "wl_data_offer")]}]},
        "wl_data_offer": {"version": 3, "requests": [], "events": []}}})
    st = analyze(prog, dm)
    o = st.objs.get("off")
    check("model: name gives the event arg's interface", o is not None and o.iface == "wl_data_offer",
          o and o.iface)
    # a `name` whose host is gone names nothing (skip:unresolved): pruned
    # with the ops that use its name
    prog = Program.parse(
        "# wlfz v1\nconnect c0\nname off o:$ev:gone.enter.4\nreq off.destroy\nroundtrip c0\n")
    check("prune_dangling drops a name without its host and its users",
          prune_dangling(prog, MODEL) == 2 and [l.kind for l in prog.lines if l.is_op] == ["connect", "roundtrip"])


if __name__ == "__main__":
    sys.exit(main())

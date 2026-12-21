#!/usr/bin/env python3
"""Unit + integration tests for the engine, runnable without a compositor (mock)."""
import json, os, sys, tempfile, shutil, random

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from wlfz import Program, Line, tokenize, quote, unquote, rename_line
from model import Model, analyze
from mutate import Mutator, Ctl
from ddmin import ddmin
import cov

PASS = 0
FAIL = 0
def check(name, cond):
    global PASS, FAIL
    if cond:
        PASS += 1
        print("ok   %s" % name)
    else:
        FAIL += 1
        print("FAIL %s" % name)

MODEL = Model.load(os.path.join(HERE, "testdata_protocols.json"))

# ---- parser round-trip ----
SAMPLES = [
    "# wlfz v1\n",
    "# wlfz v1\nconnect c0\nbind c0 comp wl_compositor 6\n",
    'connect c0\nreq comp.create_surface new:s\nreq s.set_buffer_scale i:7\nreq s.commit\n',
    'req tl.set_title s:"a b\\nc\\"d"  # trailing\n',
    'ctl "workspace 2"\nraw c0 deadbeef\nwait 20\n',
    'rawreq s 8 i:7\nrawreq obj 1 o:#1234 new:g:wl_output:99\n',
    "\n\n  \n# comment only\n",
    "bind! c0 bad xdg_wm_base 99\n",
    "connect c0",  # no trailing newline
]
for i, s in enumerate(SAMPLES):
    p = Program.parse(s)
    check("roundtrip[%d]" % i, p.serialize() == s)

# old op name "ipc" (earlier campaigns) parses as ctl, text kept
p = Program.parse('connect c0\nipc "workspace 2"\n')
check("ipc_alias_kind", p.lines[1].kind == "ctl" and p.lines[1].fields == ['"workspace 2"'])
check("ipc_alias_roundtrip", p.serialize() == 'connect c0\nipc "workspace 2"\n')
check("ipc_alias_strict", Program.parse('ipc "kill"\n', strict=True).lines[0].kind == "ctl")

# tokenizer keeps quoted spaces
check("tok_quoted", tokenize('req x.set_title s:"a b c"') == ['req', 'x.set_title', 's:"a b c"'])
check("quote_unquote", unquote(quote('a"b\nc')) == 'a"b\nc')

# ---- liveness ----
prog = Program.parse(
    "connect c0\n"
    "bind c0 comp wl_compositor 6\n"
    "req comp.create_surface new:surf\n"
    "req surf.destroy\n")
st = analyze(prog, MODEL)
check("live_comp", any(o.iface == "wl_compositor" and o.alive for o in st.objs.values()))
check("dead_surf", not st.objs["surf"].alive)
check("surf_iface", st.objs["surf"].iface == "wl_surface")

# rename
l = Program.parse("req surf.commit\n").lines[0]
rl = rename_line(l, {"surf": "xyz"})
check("rename", rl.fields[0] == "xyz.commit")

# server-created names: the client defines IFACE_K and the per-client alias
# cN_IFACE_K, so pruning keeps their ops and reqstats knows their interface
from mutate import prune_dangling
from reqstats import op_keys
prog = Program.parse(
    "connect c0\n"
    "req wl_surface_1.commit\n"
    "req c0_wl_surface_0.commit\n"
    "req nosuch_0.commit\n")
check("prune_server_names", prune_dangling(prog, MODEL) == 1 and
      [l.fields[0] for l in prog.lines if l.kind == "req"] ==
      ["wl_surface_1.commit", "c0_wl_surface_0.commit"])
check("reqstats_server_names", [k for _, k in op_keys(prog, MODEL) if k] ==
      ["wl_surface.commit", "wl_surface.commit"])

# reqstats: a request the host's interface lacks is not counted as one of
# its requests, and never_executed lists only requests a client can reach
from reqstats import ReqStats, merge
prog = Program.parse(
    "connect c0\nbind c0 out wl_output 4\nreq out.commit\n"
    "bind c0 comp wl_compositor 6\nrawreq comp 0 new:s\nreq s.commit\n")
check("reqstats_bad_request_unattributed",
      [k for _, k in op_keys(prog, MODEL)] ==
      [None, "wl_output", "?.commit", "wl_compositor", "wl_compositor.create_surface",
       "wl_surface.commit"])
_rs = ReqStats()
_rs.account(prog, {"ops_total": 6, "ops_executed": 5, "skipped": [[2, "skip:no_request"]]},
            MODEL)
_mg = merge([_rs.to_dict()], MODEL)
check("reqstats_never_real_only",
      not any(k.startswith("wl_output.commit") for k in _mg["never_executed"]) and
      "wl_surface.attach" in _mg["never_executed"] and
      "wl_surface.commit" not in _mg["never_executed"])

# reqstats: name op (o:$ev: and o:$ev!:), cN_display/cN_registry, since version
# gates in reachable_requests(), and per-build/renderer merging
from reqstats import reachable_requests, merge_by_build
_RM = Model({
    "interfaces": {
        "wl_display": {"version": 1, "requests": [
            {"name": "sync", "opcode": 0, "since": 1, "args": [
                {"name": "cb", "type": "new_id", "interface": "wl_callback"}]},
            {"name": "get_registry", "opcode": 1, "since": 1, "args": [
                {"name": "reg", "type": "new_id", "interface": "wl_registry"}]},
        ], "events": []},
        "wl_callback": {"version": 1, "requests": [], "events": []},
        "wl_registry": {"version": 1, "requests": [
            {"name": "bind", "opcode": 0, "since": 1, "args": [
                {"name": "name", "type": "uint"}, {"name": "id", "type": "new_id", "interface": None}]},
        ], "events": []},
        "mgr_v": {"version": 2, "requests": [
            {"name": "ping_v1", "opcode": 0, "since": 1, "args": []},
            {"name": "ping_v2", "opcode": 1, "since": 2, "args": []},
        ], "events": [
            {"name": "offer_v1", "since": 1, "args": [
                {"name": "id", "type": "new_id", "interface": "off_v1"}]},
            {"name": "offer_v2", "since": 2, "args": [
                {"name": "id", "type": "new_id", "interface": "off_v2"}]},
        ]},
        "off_v1": {"version": 2, "requests": [
            {"name": "destroy", "opcode": 0, "since": 1, "args": []},
            {"name": "v2_only", "opcode": 1, "since": 2, "args": []},
        ], "events": []},
        "off_v2": {"version": 2, "requests": [
            {"name": "destroy", "opcode": 0, "since": 1, "args": []},
        ], "events": []},
    },
    "globals": {"mgr_v": 1},
})
_p_nm = Program.parse(
    "connect c0\n"
    "bind c0 m mgr_v 1\n"
    "req c0_display.get_registry new:r0\n"
    "name o1 o:$ev:m.offer_v1.0\n"
    "req o1.destroy\n"
    "name o2 o:$ev!:m.offer_v1.0\n"
    "req o2.destroy\n")
check("reqstats_name_and_display",
      [k for _, k in op_keys(_p_nm, _RM)] ==
      [None, "mgr_v", "wl_display.get_registry", None, "off_v1.destroy", None, "off_v1.destroy"])
_rr = reachable_requests(_RM)
check("reqstats_reachable_honours_since",
      "mgr_v.ping_v1" in _rr and "off_v1.destroy" in _rr and
      "mgr_v.ping_v2" not in _rr and "off_v1.v2_only" not in _rr and
      "off_v2.destroy" not in _rr)
_rs1 = ReqStats(build_label="giga:asan-input", renderer="pixman")
_rs1.account(_p_nm, {"ops_total": 7, "ops_executed": 7, "skipped": []}, _RM)
_rs2 = ReqStats(build_label="giga:asan-input+gles2", renderer="gles2")
_rs2.account(_p_nm, {"ops_total": 7, "ops_executed": 7, "skipped": []}, _RM)
_comb1, _pb1, _upd1 = merge_by_build([_rs1.to_dict()], model=_RM)
_comb2, _pb2, _upd2 = merge_by_build([_rs2.to_dict()], prior=_pb1, model=_RM)
check("reqstats_merge_by_build_preserves_prior",
      set(_pb2) == {"giga:asan-input", "giga:asan-input+gles2"} and
      _upd2 == {"giga:asan-input+gles2"} and
      _comb2["programs"] == 2 and
      _comb2["by_build"]["giga:asan-input"]["programs"] == 1 and
      _comb2["by_build"]["giga:asan-input+gles2"]["renderer"] == "gles2")

# ---- mutators: never crash, parseable output, type-correctness-ish ----
rng = random.Random(42)
# a made-up target's ctl commands; only the allowed ones may be inserted
CTL_SAMPLES = ["workspace 1", "focus left", "split h", "kill", "forbidden x"]
mut = Mutator(MODEL, Ctl(allow=["workspace .*", "focus (left|right|up|down)", "split (h|v)", "kill"],
                         samples=CTL_SAMPLES), rng=rng)
base = Program.parse(
    "# wlfz v1\nconnect c0\nbind c0 comp wl_compositor 6\n"
    "bind c0 wm xdg_wm_base 5\n"
    "req comp.create_surface new:surf\n"
    "req wm.get_xdg_surface new:xs o:surf\n"
    "req xs.get_toplevel new:tl\n"
    "req tl.set_title s:\"hello\"\n"
    "req surf.commit\n")
mut.corpus = [base]
ok_parse = True
saw_scale7 = False
saw_ctl = False
for _ in range(3000):
    c = mut.mutate(base)
    txt = c.serialize()
    rp = Program.parse(txt, strict=False)
    if rp.serialize() != txt:
        ok_parse = False
    for ln in c.lines:
        if ln.kind == "req" and ".set_buffer_scale" in (ln.fields[0] if ln.fields else ""):
            if any(t in ("i:7", "u:7") for t in ln.fields[1:]):
                saw_scale7 = True
        if ln.kind == "ctl":
            saw_ctl = True
check("mutate_roundtrip", ok_parse)
check("mutate_saw_ctl", saw_ctl)

# Call each mutator directly (mutate() swallows exceptions) and count failures.
exc = {}
for w, meth in mut._weighted:
    for _ in range(400):
        child = base.copy()
        try:
            meth(child)
        except Exception as e:
            exc[meth.__name__] = exc.get(meth.__name__, 0) + 1
        # output must always round-trip
        t = child.serialize()
        if Program.parse(t).serialize() != t:
            exc[meth.__name__ + "/parse"] = exc.get(meth.__name__ + "/parse", 0) + 1
check("mutators_no_exceptions", not exc)
if exc:
    print("   exceptions:", exc)

# regression: m_mutate_arg must not clobber the rawreq opcode or new:/h: tokens
rr = Program.parse("connect c0\nrawreq surf 8 i:7 new:g:wl_output:3 h:shm:4096\n")
rrng = random.Random(5)
m3 = Mutator(MODEL, None, rng=rrng)
bad_rawreq = 0
for _ in range(400):
    c = rr.copy()
    m3.m_mutate_arg(c)
    ln = [l for l in c.lines if l.kind == "rawreq"][0]
    # opcode field stays a bare integer; new_id/fd tokens keep their prefix
    if not ln.fields[1].lstrip("-").isdigit():
        bad_rawreq += 1
    if not any(t.startswith("new:") for t in ln.fields):
        bad_rawreq += 1
    if not any(t.startswith("h:") for t in ln.fields):
        bad_rawreq += 1
check("m_mutate_arg_rawreq_safe", bad_rawreq == 0)
# the client parses rawreq opcodes 0..65535 only
check("m_mutate_arg_rawreq_opcode", all(
    0 <= int([l for l in (lambda c: (m3.m_mutate_arg(c), c)[1])(rr.copy()).lines
              if l.kind == "rawreq"][0].fields[1]) <= 65535 for _ in range(400)))

# a rawreq on a raw id names its client (cN#ID), and pruning keeps it
import re as _re
bad_raw_target = 0
for _ in range(200):
    c = Program.parse("connect c0\n")
    m3.m_rawreq_garbage(c)
    prune_dangling(c, MODEL)
    rq = [l for l in c.lines if l.kind == "rawreq"]
    if len(rq) != 1 or not _re.fullmatch(r"c[0-3]#\d+", rq[0].fields[0]):
        bad_raw_target += 1
check("m_rawreq_garbage_raw_id_client", bad_raw_target == 0)

# req -> rawreq keeps a typed new_id typed: later requests on it still run
_rq = Program.parse("connect c0\nbind c0 comp wl_compositor 6\n"
                    "req comp.create_surface new:surf\nreq surf.commit\n")
_m = Mutator(MODEL, None, rng=random.Random(2))
_bad = 0
for _ in range(100):
    c = _rq.copy()
    while not any(l.kind == "rawreq" and l.fields[0] == "comp" for l in c.lines):
        c = _rq.copy()
        _m.m_req_to_rawreq(c)
    _st = analyze(c, MODEL)
    if "new:surf" not in [l for l in c.lines if l.kind == "rawreq"][0].fields or \
            _st.objs["surf"].iface != "wl_surface":
        _bad += 1
check("req_to_rawreq_keeps_new_type", _bad == 0)

# object args: only live objects of the arg's interface on the host's client
def _obj_args_ok(prog):
    """every o:NAME arg of a req resolves (analyze) to its arg's interface
    on the host's client, or is o:null where allowed"""
    for i, l in enumerate(prog.lines):
        if l.kind != "req" or "." not in l.fields[0]:
            continue
        st = analyze(Program(prog.lines[:i]), MODEL)
        host = st.objs.get(l.fields[0].split(".")[0])
        it = MODEL.iface(host.iface) if host and host.iface else None
        r = it.req_by_name.get(l.fields[0].split(".")[1]) if it else None
        if not r:
            continue
        for a, t in zip(r["args"], l.fields[1:]):
            if a["type"] != "object":
                continue
            if t == "o:null":
                if not a.get("allow_null"):
                    return False
                continue
            o = st.objs.get(t[2:])
            if not o or not o.alive or o.client != host.client or \
                    (a.get("interface") and o.iface != a["interface"]):
                return False
    return True

_two = Program.parse(
    "connect c0\nconnect c1\nbind c0 comp wl_compositor 6\nbind c1 comp1 wl_compositor 6\n"
    "bind c0 wm xdg_wm_base 5\nreq comp.create_surface new:s0\n"
    "req comp1.create_surface new:s1\nreq comp.create_region new:rg\n"
    "req wm.get_xdg_surface new:xs o:s0\nreq xs.get_toplevel new:tl\n"
    "req tl.set_parent o:null\nreq s0.set_input_region o:rg\nreq s0.commit\n")
_mo = Mutator(MODEL, None, rng=random.Random(11))
_bad_ma = _bad_ir = 0
_seat_bound = False
for _ in range(300):
    c = _two.copy()
    _mo.m_mutate_arg(c)
    _bad_ma += not _obj_args_ok(c)
    c = _two.copy()
    _mo.m_insert_request(c)
    _bad_ir += not _obj_args_ok(c)
    _seat_bound |= any(l.kind == "bind" and l.fields[2] == "wl_seat" for l in c.lines)
check("m_mutate_arg_obj_typed", _bad_ma == 0)
check("m_insert_request_obj_typed", _bad_ir == 0)
check("m_insert_request_binds_needed_global", _seat_bound)

# requests a host's version lacks are never generated, $ev refs name an
# event the host's interface has
def _since_ok(prog):
    for i, l in enumerate(prog.lines):
        if l.kind != "req":
            continue
        st = analyze(Program(prog.lines[:i]), MODEL)
        host = st.objs.get(l.fields[0].split(".")[0])
        it = MODEL.iface(host.iface) if host and host.iface else None
        r = it.req_by_name.get(l.fields[0].split(".")[1]) if it else None
        if r and r.get("since", 1) > host.version:
            return False
        for t in l.fields[1:]:
            if ":$ev:" in t:
                obj, ev, _k = t.split(":", 2)[2].rsplit(".", 2)
                ho = st.objs.get(obj)
                hit = MODEL.iface(ho.iface) if ho and ho.iface else None
                if not hit or not any(e["name"] == ev for e in hit.events):
                    return False
    return True

_ms = Mutator(MODEL, None, rng=random.Random(12))
check("generate_since", all(_since_ok(_ms.generate()) for _ in range(300)))
_v1 = Program.parse("connect c0\nbind c0 comp wl_compositor 1\nreq comp.create_surface new:s\n"
                    "bind c0 wm xdg_wm_base 1\nreq wm.get_xdg_surface new:xs o:s\n"
                    "req xs.get_toplevel new:tl\n")
_ms.corpus = [Program.parse("connect c0\nbind c0 comp wl_compositor 6\n"
                            "req comp.create_surface new:surf\n"
                            "req surf.set_buffer_scale i:2\nreq surf.commit\n")]
_sp_ok = _ev_ok = True
for _ in range(300):
    c = _v1.copy()
    _ms.m_splice(c)
    _sp_ok &= _since_ok(c)
    c = _v1.copy()
    _ms.m_event_ref(c)
    _ev_ok &= _since_ok(c)
check("m_splice_since", _sp_ok)
check("m_event_ref_events_exist", _ev_ok)

# client liveness: inserted / moved ops stay inside their client's
# connection, and connection-killing ops leave little behind them
from mutate import op_clients
def _clients_ok(prog):
    conn = set()
    cl = op_clients(prog)
    for i, l in enumerate(prog.lines):
        if not l.is_op:
            continue
        c = cl.get(i)
        if l.kind == "connect":
            if c in conn:
                return False
            conn.add(c)
        elif c is not None and c not in conn:
            return False
        elif l.kind == "disconnect":
            conn.discard(c)
    return True

def _after_error(prog, kinds=("raw", "bind!", "rawreq")):
    """ops on the client of the first error op after it"""
    cl = op_clients(prog)
    for i, l in enumerate(prog.lines):
        if l.kind in kinds and i in cl:
            return sum(1 for k in range(i + 1, len(prog.lines))
                       if cl.get(k) == cl[i] and prog.lines[k].kind not in
                       ("disconnect", "roundtrip", "dispatch"))
    return None

_lv = Program.parse(
    "connect c0\nbind c0 comp wl_compositor 6\nreq comp.create_surface new:s0\n"
    "req s0.commit\nroundtrip c0\ndisconnect c0\nconnect c1\n"
    "bind c1 comp1 wl_compositor 6\nreq comp1.create_surface new:s1\nreq s1.commit\n"
    "bind c1 wm xdg_wm_base 5\nreq wm.get_xdg_surface new:xs o:s1\n"
    "req xs.get_toplevel new:tl\nreq s1.commit\nroundtrip c1\n")
_ml = Mutator(MODEL, None, rng=random.Random(13))
_ml.corpus = [_lv]
_bad = {}
_dead = {}
for meth in (_ml.m_bind_global, _ml.m_op_insert_roundtrip, _ml.m_op_move, _ml.m_op_delete,
             _ml.m_mid_disconnect, _ml.m_bind_bad_version, _ml.m_raw_bytes,
             _ml.m_rawreq_garbage, _ml.m_req_to_rawreq, _ml.m_destroy_then_use,
             _ml.m_surface_lifecycle, _ml.m_insert_request):
    for _ in range(300):
        c = _lv.copy()
        meth(c)
        _ml._enforce_limits(c)
        # (a disconnect amid a client's ops is a deliberate break)
        if not _clients_ok(c) and meth != _ml.m_mid_disconnect:
            _bad[meth.__name__] = _bad.get(meth.__name__, 0) + 1
        a = _after_error(c)
        if a:
            _dead[meth.__name__] = _dead.get(meth.__name__, 0) + a
check("mutators_keep_client_liveness", not _bad)
if _bad:
    print("   ", _bad)
# errors mostly at a client's end: under one dead op per mutation on average
check("error_ops_leave_little_dead", all(v < 300 for v in _dead.values()))
if _dead:
    print("   dead ops after errors per 300:", _dead)
# server-created names belong to their client; a moved error op stays
# after its client's ops; the lifecycle stays on the client of a live wm
check("op_clients_server_names", op_clients(Program.parse(
    "connect c0\nreq c0_wl_surface_0.commit\n")).get(1) == "c0")
_rt = Program.parse("connect c0\nbind c0 comp wl_compositor 6\n"
                    "req comp.create_surface new:s\nreq s.commit\nraw c0 deadbeef\n")
_mv = Mutator(MODEL, None, rng=random.Random(15))
check("m_op_move_error_stays_last", all(
    (lambda c: [l.kind for l in c.lines if l.is_op][-1] == "raw" or
     [l.kind for l in c.lines if l.is_op].index("raw") > 3)((lambda c: (_mv.m_op_move(c), c)[1])(_rt.copy()))
    for _ in range(300)))
_wm = Program.parse("connect c0\nbind c0 wm xdg_wm_base 5\nconnect c1\n")
check("m_surface_lifecycle_one_client", all(
    _clients_ok(c) and _obj_args_ok(c) for c in
    ((lambda c: (_mv.m_surface_lifecycle(c), c)[1])(_wm.copy()) for _ in range(200))))

# ... but they are still generated
_errs = sum(1 for _ in range(200) for l in
            (lambda c: (_ml.m_raw_bytes(c), c)[1])(_lv.copy()).lines if l.kind == "raw")
check("error_ops_still_generated", _errs >= 190)

# objects the compositor creates (event new_ids) are known after the
# client reads events, under the client's names cN_IFACE_0, and requests
# are generated on them
_SM = Model({"interfaces": {
    "mgr": {"version": 2, "requests": [], "events": [
        {"name": "tool_added", "since": 1, "args": [
            {"name": "id", "type": "new_id", "interface": "tool"}]}]},
    "tool": {"version": 2, "requests": [
        {"name": "destroy", "opcode": 0, "since": 1, "type": "destructor", "args": []}],
        "events": [{"name": "ring", "since": 2, "args": [
            {"name": "id", "type": "new_id", "interface": "ring"}]}]},
    "ring": {"version": 2, "requests": [
        {"name": "set_feedback", "opcode": 0, "since": 1, "args": [
            {"name": "s", "type": "string"}]}], "events": []}},
    "globals": {"mgr": 2}})
_sp = Program.parse("connect c0\nbind c0 m mgr 2\nroundtrip c0\n")
_sst = analyze(_sp, _SM)
check("server_objs_adopted", {"c0_tool_0", "c0_ring_0"} <= set(_sst.objs) and
      _sst.objs["c0_ring_0"].iface == "ring" and _sst.objs["c0_tool_0"].server)
check("server_objs_not_before_events",
      "c0_tool_0" not in analyze(Program.parse("connect c0\nbind c0 m mgr 2\n"), _SM).objs)
check("server_objs_version", "c0_ring_0" not in analyze(Program.parse(
    "connect c0\nbind c0 m mgr 1\nroundtrip c0\n"), _SM).objs)
_msv = Mutator(_SM, None, rng=random.Random(14))
_srv_reqs = set()
for _ in range(300):
    c = _sp.copy()
    _msv.m_insert_request(c)
    _srv_reqs |= {l.fields[0] for l in c.lines if l.kind == "req"}
check("server_objs_requests_generated", {"c0_tool_0.destroy", "c0_ring_0.set_feedback"} <= _srv_reqs)

# observed server objects (# wlfz-srv:): use real cN_IFACE_K (including _1+)
# instead of guessing _0; '-' means none observed; absent falls back to _0
from model import parse_srv_header
import fuzz as _fz
_sp_obs = Program.parse(
    "# wlfz v1\n# wlfz-srv: c0_tool_0 c0_tool_1\n"
    "connect c0\nroundtrip c0\nbind c0 m mgr 2\nroundtrip c0\n")
check("srv_header_parsed",
      parse_srv_header(_sp_obs) == [("c0_tool_0", "c0", "tool"), ("c0_tool_1", "c0", "tool")])
check("srv_header_absent_is_none", parse_srv_header(_sp) is None)
# before mgr is bound (at first roundtrip, line index 4), c0_tool_0 is not yet adopted
check("srv_obs_waits_for_creator",
      "c0_tool_0" not in analyze(_sp_obs, _SM, upto=4).objs)
_sst_obs = analyze(_sp_obs, _SM)
check("srv_obs_uses_exact_names",
      {"c0_tool_0", "c0_tool_1"} <= set(_sst_obs.objs) and
      "c0_ring_0" not in _sst_obs.objs and
      _sst_obs.objs["c0_tool_1"].server and _sst_obs.objs["c0_tool_1"].version == 2)
_sp_none = Program.parse("# wlfz v1\n# wlfz-srv: -\nconnect c0\nbind c0 m mgr 2\nroundtrip c0\n")
check("srv_obs_dash_adopts_none",
      not analyze(_sp_none, _SM).live_objs(server=True))
_msv_obs = Mutator(_SM, None, rng=random.Random(14))
_obs_reqs = set()
for _ in range(300):
    c = _sp_obs.copy()
    _msv_obs.m_insert_request(c)
    _obs_reqs |= {l.fields[0] for l in c.lines if l.kind == "req"}
check("srv_obs_generates_multi_instance",
      "c0_tool_1.destroy" in _obs_reqs and
      not any(r.startswith("c0_ring_0.") for r in _obs_reqs))
# prune_dangling drops uncreated server objects when # wlfz-srv: is present
_p_srv_prune = Program.parse(
    "# wlfz v1\n# wlfz-srv: c0_tool_0\n"
    "connect c0\nbind c0 m mgr 2\nroundtrip c0\n"
    "req c0_tool_0.destroy\nreq c0_ring_0.set_feedback s:\"x\"\n")
check("prune_dangling_respects_srv_header",
      prune_dangling(_p_srv_prune, _SM) == 1 and
      [l.fields[0] for l in _p_srv_prune.lines if l.kind == "req"] == ["c0_tool_0.destroy"])
# header helpers in fuzz.py
check("fuzz_client_server_objs_absent", _fz.client_server_objs([{}]) is None)
check("fuzz_client_server_objs_empty", _fz.client_server_objs([{"server_objs": []}]) == "-")
check("fuzz_client_server_objs_dedup",
      _fz.client_server_objs([{"server_objs": ["c0_a_0", "c0_a_1", "c0_a_0"]}]) == "c0_a_0 c0_a_1")
_hdr_t = _fz.with_srv_header("# wlfz v1\n# wlfz-variant: v\n# wlfz-died: c0@2\nconnect c0\n", "c0_a_0")
check("fuzz_with_srv_header_order",
      _hdr_t.splitlines()[:4] == ["# wlfz v1", "# wlfz-variant: v", "# wlfz-died: c0@2", "# wlfz-srv: c0_a_0"])
check("fuzz_with_srv_header_replace",
      _fz.with_srv_header(_hdr_t, "-").count("# wlfz-srv:") == 1 and "# wlfz-srv: -" in _fz.with_srv_header(_hdr_t, "-"))

# fd args named for a listening socket / hangup pipe get one
from mutate import FD_TOKENS, UDMABUF_FD_TOKENS, SYNCOBJ_FD_TOKENS
check("fd_tokens_listen_sock", "h:listen_sock" in FD_TOKENS)
check("fd_tokens_no_udmabuf_by_default",
      not any(t.startswith("h:udmabuf:") for t in FD_TOKENS))
check("fd_tokens_no_syncobj_by_default",
      not any(t.startswith("h:syncobj") for t in FD_TOKENS))
_fr = Mutator(MODEL, None, rng=random.Random(9))
_toks = [_fr._arg_token({"type": "fd", "name": "listen_fd"}, analyze(base, MODEL), "c0")
         for _ in range(200)]
check("fd_listen_fd_mostly_socket", _toks.count("h:listen_sock") > 140)
_gen_fds = [_fr._arg_token({"type": "fd", "name": "fd"}, analyze(base, MODEL), "c0")
            for _ in range(200)]
check("fd_default_mutator_no_udmabuf",
      not any(t.startswith("h:udmabuf:") for t in _gen_fds))
check("fd_default_mutator_no_syncobj",
      not any(t.startswith("h:syncobj") for t in _gen_fds))
_fr_dma = Mutator(MODEL, None, rng=random.Random(9), dmabuf=True)
_dma_fds = [_fr_dma._arg_token({"type": "fd", "name": "fd"}, analyze(base, MODEL), "c0")
            for _ in range(200)]
check("fd_dmabuf_mutator_emits_udmabuf",
      any(t in UDMABUF_FD_TOKENS for t in _dma_fds))
# syncobj=True without wp_linux_drm_syncobj_manager_v1 advertised must NOT emit h:syncobj
_fr_no_gl = Mutator(MODEL, None, rng=random.Random(9), syncobj=True)
_no_gl_fds = [_fr_no_gl._arg_token({"type": "fd", "name": "fd"}, analyze(base, MODEL), "c0",
                                   host_iface="wp_linux_drm_syncobj_manager_v1")
              for _ in range(200)]
check("fd_syncobj_gated_on_global",
      not any(t.startswith("h:syncobj") for t in _no_gl_fds))
# syncobj=True WITH wp_linux_drm_syncobj_manager_v1 advertised emits h:syncobj mostly
_sync_m = Model({"interfaces": {
    "wp_linux_drm_syncobj_manager_v1": {"version": 1, "events": [], "requests": [
        {"name": "import_timeline", "since": 1, "args": [
            {"name": "id", "type": "new_id", "interface": "wp_linux_drm_syncobj_timeline_v1"},
            {"name": "fd", "type": "fd"}]}]},
    "wp_linux_drm_syncobj_timeline_v1": {"version": 1, "events": [], "requests": []},
}, "globals": {"wp_linux_drm_syncobj_manager_v1": 1}})
_fr_so = Mutator(_sync_m, None, rng=random.Random(9), syncobj=True)
_so_fds = [_fr_so._arg_token({"type": "fd", "name": "fd"}, analyze(base, _sync_m), "c0",
                             host_iface="wp_linux_drm_syncobj_manager_v1",
                             req_name="import_timeline")
           for _ in range(200)]
_n_so = sum(1 for t in _so_fds if t in SYNCOBJ_FD_TOKENS)
check("fd_syncobj_mutator_mostly_syncobj_with_invalid_share", 140 < _n_so < 200)
# syncobj_signal AST roundtrip, names_used, rename_line, and prune_dangling
_sp_so = Program.parse(
    "# wlfz v1\nconnect c0\nbind c0 m wp_linux_drm_syncobj_manager_v1 1\n"
    "req m.import_timeline new:tl0 h:syncobj\nsyncobj_signal tl0 2\n")
from wlfz import names_used as _names_used
check("syncobj_signal_roundtrip", _sp_so.serialize() == Program.parse(_sp_so.serialize(), strict=True).serialize())
check("syncobj_signal_names_used", _names_used(_sp_so.lines[4]) == ["tl0"])
check("syncobj_signal_rename",
      rename_line(_sp_so.lines[4], {"tl0": "p1_tl"}).render() == "syncobj_signal p1_tl 2")
_sp_so_dangling = Program.parse("# wlfz v1\nconnect c0\nsyncobj_signal tl0 2\n")
from mutate import prune_dangling as _prune_d
_prune_d(_sp_so_dangling, _sync_m)
check("syncobj_signal_prune_dangling",
      not any(l.kind == "syncobj_signal" for l in _sp_so_dangling.lines))

# generator
for _ in range(200):
    g = mut.generate()
    assert g.serialize() == Program.parse(g.serialize()).serialize()
check("generate_ok", True)

# ctl policy respected, generator used
mut2 = Mutator(MODEL, Ctl(allow=["workspace [0-9]+$"], samples=CTL_SAMPLES,
                          gen=lambda r: r.choice(["workspace %d" % r.randint(0, 9), "nope"]),
                          gen_ratio=0.5, weight=20), rng=random.Random(1))
saw_gen = False
bad = 0
for _ in range(500):
    c = mut2.mutate(base)
    for ln in c.lines:
        if ln.kind == "ctl":
            cmd = unquote(ln.fields[0]) if ln.fields and ln.fields[0].startswith('"') else ""
            import re
            if not re.match("workspace [0-9]+$", cmd):
                bad += 1
            if cmd != "workspace 1":
                saw_gen = True
check("ctl_policy", bad == 0)
check("ctl_gen_used", saw_gen)

# the policy matches whole commands, as the client's ^(RE)$ does: a command
# that only starts with an allowed one is not inserted
mut4 = Mutator(MODEL, Ctl(allow=["focus (left|right)", "kill"], samples=["focus left"]),
               rng=random.Random(4))
check("ctl_policy_whole", mut4._ctl_ok("focus left") and mut4._ctl_ok("kill")
      and not mut4._ctl_ok("focus leftx") and not mut4._ctl_ok("kill; exec foot")
      and not mut4._ctl_ok("xkill"))
mut5 = Mutator(MODEL, Ctl(allow=["workspace [0-9]"], samples=["workspace 1", "workspace 12"],
                          weight=20), rng=random.Random(5))
check("ctl_policy_prefix_not_inserted",
      not any(ln.kind == "ctl" and unquote(ln.fields[0]) == "workspace 12"
              for _ in range(300) for ln in mut5.mutate(base).lines))

# no ctl source: no ctl ops
mut3 = Mutator(MODEL, None, rng=random.Random(3))
check("no_ctl", not any(ln.kind == "ctl" for _ in range(300)
                        for ln in mut3.mutate(base).lines))

# ---- ddmin ----
# minimal subset reproducing: predicate true iff "X" present
items = list("ABXCDXE")
def pred(ss): return "X" in ss
res = ddmin(items, pred)
check("ddmin_finds_X", "X" in res and len(res) < len(items))

# ---- coverage bucketing ----
raw = bytes([0,1,2,3,4,8,16,200]) + b"\x00"*(cov.MAP_SIZE-8)
b = cov.classify(raw)
check("classify_len", len(b) == cov.MAP_SIZE)
check("classify_buckets", (b[0],b[1],b[2],b[3],b[4],b[5],b[6],b[7]) == (0,1,2,4,8,16,32,128))
v = cov.Virgin()
nv = v.novelty(b)
check("virgin_novel", nv is not None)
g = v.commit(b)
check("virgin_commit", g == 7)   # 7 nonzero edges
check("virgin_nomore", v.novelty(b) is None)

# per-boot mode arithmetic: novelty() returns bytes; the engine folds it to an
# int so `vb & vb2` works (regression for the per-boot fallback path).
v2 = cov.Virgin()
nb = v2.novelty(b)
vb_int = int.from_bytes(nb, "little")
raw2 = bytes([0,1,0,3,4,0,0,200]) + b"\x00"*(cov.MAP_SIZE-8)
nb2 = v2.novelty(cov.classify(raw2))
vb2_int = int.from_bytes(nb2, "little")
check("per_boot_and_int", isinstance(vb_int & vb2_int, int))

# reload cap and wait budget charging in _enforce_limits
m_lim = Mutator(MODEL, rng=random.Random(1))
p_rel = Program.parse('connect c0\nctl "reload"\nctl "reload"\nctl "reload"\nwait 550\nroundtrip c0\n')
m_lim._enforce_limits(p_rel)
reloads_left = [l for l in p_rel.lines if l.kind == "ctl" and l.fields == ['"reload"']]
waits_left = [int(l.fields[0]) for l in p_rel.lines if l.kind == "wait"]
check("enforce_reload_cap", len(reloads_left) == 1)
check("enforce_reload_wait_charge", waits_left == [Mutator.MAX_WAIT_MS - Mutator.RELOAD_WAIT_MS])
p_tw = Program.parse("connect c0\nroundtrip c0\n")
m_tw = Mutator(MODEL, ctl=Ctl(allow=[r".*"], samples=["focus next"]), rng=random.Random(5))
m_tw.m_time_wait(p_tw)
check("m_time_wait_inserts_wait", any(l.kind == "wait" and int(l.fields[0]) >= 150 for l in p_tw.lines))

# client death header: truncate dead tail ops or move killing op to tail
from mutate import strip_died_header
p_dead = Program.parse(
    "# wlfz v1\n# wlfz-died: c0@3\n"
    "connect c0\n"
    "bind c0 comp wl_compositor 6\n"
    "raw c0 deadbeef\n"
    "roundtrip c0\n"
    "req comp.create_surface new:s0\n"
    "req s0.commit\n")
p_t = p_dead.copy()
d_map = strip_died_header(p_t)
check("died_header_parsed", d_map == {"c0": 3})
m_lim._prune_client_death(p_t, d_map, mode="truncate")
check("died_truncate_drops_tail",
      not any(l.kind == "req" for l in p_t.lines))
p_m = p_dead.copy()
d_map2 = strip_died_header(p_m)
m_lim._prune_client_death(p_m, d_map2, mode="move")
op_kinds = [l.kind for l in p_m.lines if l.is_op]
check("died_move_puts_kill_at_tail", op_kinds[-1] == "raw")

# multi-client death pruning + doomed-client avoidance during mutation
p_multi_dead = Program.parse(
    "# wlfz v1\n# wlfz-died: c0@2 c1@6\n"
    "connect c0\n"
    "bind c0 comp0 wl_compositor 6\n"
    "roundtrip c0\n"
    "req comp0.create_surface new:s0\n"
    "connect c1\n"
    "bind c1 comp1 wl_compositor 6\n"
    "roundtrip c1\n"
    "req comp1.create_surface new:s1\n")
p_md = p_multi_dead.copy()
d_multi = strip_died_header(p_md)
m_md = Mutator(MODEL, None, rng=random.Random(1))
dead_at = m_md._prune_client_deaths(p_md, d_multi)
check("died_multi_prunes_both_clients",
      not any(l.kind == "req" for l in p_md.lines) and len(dead_at) == 2)
st_after = analyze(p_md, MODEL, dead_lines=dead_at)
check("died_marks_both_doomed", st_after.doomed == {"c0", "c1"} and st_after.usable_clients() == [])
# mutate() on a dead-c0 program does not append new c0 requests after c0's death line
p_dead_only = Program.parse(
    "# wlfz v1\n# wlfz-died: c0@2\n"
    "connect c0\n"
    "bind c0 comp0 wl_compositor 6\n"
    "roundtrip c0\n"
    "req comp0.create_surface new:s0\n"
    "req s0.commit\n")
_appended_dead_c0 = 0
for _s in range(50):
    _mm = Mutator(MODEL, None, rng=random.Random(_s))
    _ch = _mm.mutate(p_dead_only, rounds=1)
    _cl = op_clients(_ch)
    _ops = [(i, l) for i, l in enumerate(_ch.lines) if l.is_op]
    _rts = [i for i, l in _ops if l.kind == "roundtrip" and l.fields == ["c0"]]
    if _rts:
        # no req on c0 should be appended after c0's final death roundtrip
        if any(l.kind == "req" and _cl.get(i) == "c0" for i, l in _ops if i > _rts[-1]):
            _appended_dead_c0 += 1
check("died_mutate_avoids_dead_client_tail", _appended_dead_c0 == 0)

# invalid-enum model helpers and m_invalid_enum mutator
enum_model = Model({
    "interfaces": {
        "wp_test": {
            "version": 2, "protocol": "test_proto",
            "requests": [
                {"name": "set_mode", "opcode": 0, "since": 1, "type": None,
                 "args": [{"name": "mode", "type": "uint", "interface": None,
                           "allow_null": False, "enum": "wp_test.mode"}]},
                {"name": "set_flags", "opcode": 1, "since": 1, "type": None,
                 "args": [{"name": "flags", "type": "uint", "interface": None,
                           "allow_null": False, "enum": "wp_test.flags"}]},
            ],
            "events": [],
        },
    },
    "enums": {
        "wp_test.mode": {"a": 1, "b": 2, "c": 3},
        "wp_test.flags": {"f0": 1, "f1": 2},
    },
    "enum_meta": {
        "wp_test.mode": {
            "protocol": "test_proto", "bitfield": False,
            "entries": [{"name": "a", "value": 1, "since": 1},
                        {"name": "b", "value": 2, "since": 1},
                        {"name": "c", "value": 3, "since": 2}],
        },
        "wp_test.flags": {
            "protocol": "test_proto", "bitfield": True,
            "entries": [{"name": "f0", "value": 1, "since": 1},
                        {"name": "f1", "value": 2, "since": 2}],
        },
    },
    "globals": {"wp_test": 2},
})
rng_e = random.Random(42)
bad_modes_v1 = {enum_model.invalid_enum_value("wp_test.mode", rng_e, "wp_test", 1, "test_proto")
                for _ in range(40)}
check("invalid_enum_v1_valid_excluded", 1 not in bad_modes_v1 and 2 not in bad_modes_v1)
check("invalid_enum_v1_includes_future_or_zero", bool({0, 3} & bad_modes_v1))
bad_flags_v1 = [enum_model.invalid_enum_value("wp_test.flags", rng_e, "wp_test", 1, "test_proto")
                for _ in range(40)]
check("invalid_bitfield_v1_unknown_bits", all((v & ~1) != 0 for v in bad_flags_v1))
check("enum_allowlisted_layer_v3", enum_model.enum_allowlisted(
    "zwlr_layer_surface_v1", "set_keyboard_interactivity", "keyboard_interactivity", 3))
check("enum_not_allowlisted_layer_v4", not enum_model.enum_allowlisted(
    "zwlr_layer_surface_v1", "set_keyboard_interactivity", "keyboard_interactivity", 4))
m_en = Mutator(enum_model, rng=random.Random(7))
p_en = Program.parse("# wlfz v1\nconnect c0\nbind c0 t wp_test 1\nreq t.set_mode u:1\n")
m_en.m_invalid_enum(p_en)
mode_vals = [int(l.fields[1][2:]) for l in p_en.lines if l.kind == "req" and l.fields[0] == "t.set_mode"]
check("m_invalid_enum_mutates_to_invalid", bool(mode_vals) and any(v not in (1, 2) for v in mode_vals))
check("m_invalid_enum_adds_roundtrip", any(l.kind == "roundtrip" for l in p_en.lines))

# named shared-memory fds: parse/roundtrip, names_defined/used, rename, prune_dangling, m_shm_fd
from wlfz import names_defined, names_used
p_fd = Program.parse(
    "# wlfz v1\nconnect c0\nbind c0 shm wl_shm 1\n"
    "fd_shm m0 65536 80\n"
    "req shm.create_pool new:p0 h:$m0 i:65536\n"
    "fd_trunc m0 4096\n"
    "fd_grow m0 131072 44\n"
    "fd_write m0 0 4096 cc\n"
    "fd_write m0 0 a:deadbeef\n"
    "fd_close m0\n")
check("named_fd_roundtrip", p_fd.serialize() == Program.parse(p_fd.serialize(), strict=True).serialize())
check("named_fd_defined", names_defined(p_fd.lines[3]) == ["m0"])
check("named_fd_used_req", "m0" in names_used(p_fd.lines[4]))
check("named_fd_used_ops", all(names_used(p_fd.lines[k]) == ["m0"] for k in (5, 6, 7, 8, 9)))
rn_req = rename_line(p_fd.lines[4], {"m0": "x_m0"})
rn_tr = rename_line(p_fd.lines[5], {"m0": "x_m0"})
check("named_fd_rename", "h:$x_m0" in rn_req.fields and rn_tr.fields[0] == "x_m0")
p_fd_prune = Program.parse(
    "connect c0\nbind c0 shm wl_shm 1\n"
    "req shm.create_pool new:p0 h:$missing i:4096\n"
    "fd_trunc missing 0\nfd_grow missing 8192 44\n"
    "fd_write missing 0 16 ff\nfd_close missing\n")
check("named_fd_prune_dangling", prune_dangling(p_fd_prune, MODEL) == 5)
# m_shm_fd in-place upgrade and self-contained modes
m_fd = Mutator(MODEL, rng=random.Random(11))
p_pool = Program.parse(
    "# wlfz v1\nconnect c0\nbind c0 comp wl_compositor 6\nbind c0 shm wl_shm 1\n"
    "req shm.create_pool new:p0 h:shm:65536:80 i:65536\n"
    "req p0.create_buffer new:b0 i:0 i:128 i:128 i:512 u:1\n"
    "req comp.create_surface new:s0\nreq s0.attach o:b0 i:0 i:0\nreq s0.commit\n")
p_up = p_pool.copy()
m_fd.m_shm_fd(p_up, mode="inplace")
up_txt = p_up.serialize()
check("m_shm_fd_inplace", "fd_shm " in up_txt and "h:$" in up_txt and
      any(op in up_txt for op in ("fd_trunc ", "fd_grow ", "fd_write ")))
# self-contained modes across full sway globals (including wp_color_manager_v1)
full_gl = dict(MODEL.globals)
full_gl.update({
    "zwp_virtual_keyboard_manager_v1": 1, "wl_seat": 9,
    "zwlr_gamma_control_manager_v1": 1, "wl_output": 4,
    "zwlr_screencopy_manager_v1": 3, "wp_color_manager_v1": 2,
})
m_full_model = Model({"interfaces": MODEL.raw["interfaces"], "enums": MODEL.enums,
                      "enum_meta": MODEL.enum_meta, "globals": full_gl})
m_fd_full = Mutator(m_full_model, rng=random.Random(13))
for tgt, marker in [("shm_pool", ".create_pool"), ("keymap", "fd_shm "),
                    ("gamma", ".set_gamma"), ("icc", ".set_icc_file")]:
    pc = Program.parse("# wlfz v1\nconnect c0\n")
    m_fd_full.m_shm_fd(pc, mode=tgt)
    txt = pc.serialize()
    check("m_shm_fd_mode_%s" % tgt,
          marker in txt and "h:$" in txt and Program.parse(txt, strict=True).serialize() == txt)
# m_mutate_arg mutates fd_trunc/fd_grow/fd_write without breaking syntax
p_fa = Program.parse("connect c0\nfd_shm m0 4096 80\nfd_trunc m0 100\nfd_grow m0 8192 44\nfd_write m0 0 64 aa\n")
for _ in range(50):
    m_fd.m_mutate_arg(p_fa)
check("m_mutate_arg_fd_ops", Program.parse(p_fa.serialize(), strict=True).serialize() == p_fa.serialize())

print("\n%d passed, %d failed" % (PASS, FAIL))
sys.exit(1 if FAIL else 0)

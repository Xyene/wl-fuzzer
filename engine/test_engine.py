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

# fd args named for a listening socket / hangup pipe get one
from mutate import FD_TOKENS
check("fd_tokens_listen_sock", "h:listen_sock" in FD_TOKENS)
_fr = Mutator(MODEL, None, rng=random.Random(9))
_toks = [_fr._arg_token({"type": "fd", "name": "listen_fd"}, analyze(base, MODEL), "c0")
         for _ in range(200)]
check("fd_listen_fd_mostly_socket", _toks.count("h:listen_sock") > 140)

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

print("\n%d passed, %d failed" % (PASS, FAIL))
sys.exit(1 if FAIL else 0)

#!/usr/bin/env python3
"""engine/txngen.py with sway's txncmds.py, without a compositor:

- every command txn_ctl makes (synth on and off) passes the ctl policy;
- snippets on the sway seeds and on programs without windows parse, keep
  the program's waits within the mutator's budget, use only names defined
  before them, never roundtrip the slow client between its configure and
  its ack, and reach every form;
- `never` drops the slow toplevel's later acks;
- the snippet reproduces the shape of swaywm/sway#9443 (a split reaped
  while a sibling hasn't acked, then a click);
- with --txn-weight 0 the mutator draws exactly what it drew before.
"""
import os
import random
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "engine"))

import targets  # noqa: E402
from targets.sway import txncmds  # noqa: E402
from wlfz import Program, names_defined, names_used, unquote  # noqa: E402
from model import Model  # noqa: E402
from mutate import Mutator, Ctl  # noqa: E402
from txngen import TxnGen, scan, total_wait  # noqa: E402

FAIL = 0


def check(name, cond, detail=""):
    global FAIL
    print(("ok   " if cond else "FAIL ") + name + ("" if cond else "  " + str(detail)))
    if not cond:
        FAIL += 1


DENY = ("exec", "exit", "include", "swaybg", "swaybar", "status_command",
        "swaynag", "for_window", "xkb_file")
CHAIN_MAX = 3
ALLOW = [re.compile("^(%s)$" % p)
         for p in targets.ctl_policy_regexes(targets.load("sway"))]


def split_commands(cmd):
    """sway's command list: split at ',' and ';' outside double quotes;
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


def policy_ok(cmd):
    """ctl_policy.c target_ctl_allowed in Python (as test_ctlgen.py)."""
    if not cmd or len(cmd) > 1024 or any(ord(c) < 0x20 or ord(c) >= 0x7f for c in cmd):
        return False
    if any(w in cmd for w in DENY):
        return False
    parts = split_commands(cmd)
    return 0 < len(parts) <= CHAIN_MAX and all(any(r.match(c.strip(" ")) for r in ALLOW)
                                           for c in parts)


# commands
r = random.Random(1)
cmds = []
for synth in (False, True):
    for _ in range(5000):
        for kind in ("open", "tree", "focus"):
            cmds += txncmds.cmds(r, kind, synth)
        d = txncmds.cmds(r, "drag", synth)
        if d:
            cmds += d[0] + d[1]
bad = sorted({c for c in cmds if not policy_ok(c)})
check("commands_pass_policy (%d)" % len(cmds), not bad, bad[:10])
check("no_drag_without_synth", txncmds.cmds(r, "drag", False) is None)


def tcmds(rng, kind):
    return txncmds.cmds(rng, kind, True)


SEEDS = os.path.join(REPO, "targets", "sway", "seeds", "valid")
progs = [Program.parse(open(os.path.join(SEEDS, f)).read())
         for f in sorted(os.listdir(SEEDS)) if f.endswith(".wlfz")]
progs += [Program.parse("# wlfz v1\n"), Program.parse("# wlfz v1\nconnect c0\nroundtrip c0\n")]

g = TxnGen(weight=2, cmds=tcmds)
forms = {}
ok_parse = ok_budget = ok_names = ok_rt = ok_policy = ok_never = True
bad_names = []
for seed in range(1500):
    rng = random.Random(seed)
    base = progs[seed % len(progs)]
    p = base.copy()
    form = g.mutate(p, rng, policy_ok)
    forms[form] = forms.get(form, 0) + 1
    if form is None:                    # no two clients free for new windows
        continue
    text = p.serialize()
    try:
        Program.parse(text, strict=True)
    except Exception as e:
        ok_parse = False
        bad_names.append(("parse", seed, e))
    if total_wait(p) > max(400, total_wait(base)):
        ok_budget = False
    defined = set()
    for l in p.lines:
        if not l.is_op:
            continue
        if l.kind == "ctl" and not policy_ok(unquote(l.fields[0])):
            ok_policy = False
        for nm in names_used(l):
            if nm not in defined and not re.match(r"^(c[0-3]_)?[a-z0-9_]+_\d+$", nm):
                ok_names = False
                bad_names.append((seed, nm, l.render()))
        defined.update(names_defined(l))
    # the slow client reads nothing between the snippet's capture
    # roundtrip and its ack (or the end of the snippet), and acks with $ev!
    _, slow, at, n = g.last
    snip = p.lines[at:at + n]
    rts = [i for i, l in enumerate(snip) if l.kind == "roundtrip" and l.fields == [slow.client]]
    acks = [i for i, l in enumerate(snip) if l.kind == "req" and
            l.fields[0] == slow.xs + ".ack_configure"]
    if not rts or any(rts[0] < i < (acks[0] if acks else n) for i in rts[1:]
                      if form != "latest"):
        ok_rt = False
    if form == "late" and not (acks and snip[acks[0] - 1].kind == "wait" or
                               total_wait(base) + 230 > 400):
        ok_rt = False
    if any("$ev!:%s.configure.0" % slow.xs not in snip[i].fields[1] for i in acks):
        ok_rt = False
    if form == "never" and any(l.kind == "req" and l.fields[0] == slow.xs + ".ack_configure"
                               for l in p.lines[at:]):
        ok_never = False
check("snippets_parse", ok_parse, bad_names[:3])
check("wait_budget", ok_budget)
check("names_defined_before_use", ok_names, bad_names[:5])
check("ctl_policy", ok_policy)
check("slow_client_reads_nothing_until_its_ack", ok_rt)
check("never_drops_later_acks", ok_never)
check("all_forms %s" % sorted((k or "-", v) for k, v in forms.items()),
      all(forms.get(f, 0) > 50 for f in ("late", "latest", "never", "commit")))

# the #9443 shape: two clients, `splitv`/`layout tabbed`/`splitv` while one
# hasn't acked, the other closes its window, then pointer input
shape = 0
for seed in range(3000):
    rng = random.Random(seed)
    p = Program.parse("# wlfz v1\n")
    g.mutate(p, rng, policy_ok)
    t = p.serialize()
    if 'ctl "splitv"\nctl "layout tabbed"\nctl "splitv"' in t and "_t.destroy" in t \
            and "synth ptr" in t:
        shape += 1
check("issue_9443_shape (%d/3000)" % shape, shape > 0)

# weight 0: the same programs as the mutator before m_txn existed (its
# weight list without m_txn and the generators appended after it)
model = Model.load(os.path.join(REPO, "engine", "testdata_protocols.json"))
ctl = Ctl(allow=[p.pattern for p in ALLOW], samples=["layout tabbed", "kill"], weight=4)
same = True
for seed in range(200):
    a = Mutator(model, ctl, rng=random.Random(seed))
    k = [m.__name__ for _, m in a._weighted].index("m_txn")
    assert all(w == 0 for w, _ in a._weighted[k:])
    del a._weighted[k:]
    b = Mutator(model, ctl, rng=random.Random(seed), txn=TxnGen(weight=0, cmds=tcmds))
    pa, pb = progs[seed % len(progs)], progs[seed % len(progs)]
    for _ in range(5):
        pa, pb = a.mutate(pa), b.mutate(pb)
    if pa.serialize() != pb.serialize():
        same = False
        break
check("weight0_unchanged", same)

print("FAILED" if FAIL else "all ok")
sys.exit(1 if FAIL else 0)

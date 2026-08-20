#!/usr/bin/env python3
"""Tree-state features (state.py), without a compositor:

- geometry, names, ids and sibling order don't change the features;
- layouts, flags, depth and the focus path do;
- the hidden scratchpad and held `synth` input show up in F:;
- the program-start checkpoint's features are not credited;
- "=" lines reuse the previous tree with the input held at that op.
"""
import copy
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "engine"))

from targets.sway import state as S  # noqa: E402
from wlfz import Program  # noqa: E402

FAIL = 0


def check(n, c):
    global FAIL
    print(("ok   " if c else "FAIL ") + n)
    if not c:
        FAIL += 1


_id = [100]


def view(focused=False, **kw):
    _id[0] += 1
    n = {"id": _id[0], "type": "con", "name": "t%d" % _id[0], "pid": 42,
         "app_id": "a%d" % _id[0], "layout": "none", "focused": focused,
         "rect": {"x": _id[0], "y": 0, "width": 300 + _id[0], "height": 200},
         "nodes": [], "floating_nodes": [], "fullscreen_mode": 0,
         "sticky": False, "urgent": False, "marks": [], "scratchpad_state": "none"}
    n.update(kw)
    return n


def con(layout, kids, **kw):
    _id[0] += 1
    n = {"id": _id[0], "type": "con", "name": None, "layout": layout,
         "focused": False, "nodes": kids, "floating_nodes": [],
         "fullscreen_mode": 0, "sticky": False, "urgent": False, "marks": []}
    n.update(kw)
    return n


def ws(name, kids, flt=(), layout="splith", focused=False):
    return {"id": hash(name) & 0xffff, "type": "workspace", "name": name,
            "layout": layout, "focused": focused, "nodes": kids,
            "floating_nodes": list(flt)}


def tree(wss, scratch=(), outputs=1):
    outs = [{"type": "output", "name": "HEADLESS-%d" % (i + 1),
             "nodes": wss if i == 0 else []} for i in range(outputs)]
    sp = {"type": "output", "name": "__i3",
          "nodes": [ws("__i3_scratch", [], scratch)]}
    return {"type": "root", "name": "root", "nodes": [sp] + outs}


def F(t, held=""):
    return S.tree_features(t, held)


def path_of(fs):
    return next(f for f in fs if f.startswith("F:"))


# geometry / names / ids / order don't matter
a = tree([ws("1", [view(True), con("tabbed", [view(), view()])])])
b = copy.deepcopy(a)
for n in b["nodes"][1]["nodes"][0]["nodes"]:
    n["name"] = "other"
    n["id"] = 7
b["nodes"][1]["nodes"][0]["nodes"].reverse()
b["nodes"][1]["nodes"][0]["name"] = "9"
check("normalized", F(a) == F(b))

# layouts, flags, depth matter
c = tree([ws("1", [view(True), con("stacked", [view(), view()])])])
check("layout", F(a) != F(c))
d = tree([ws("1", [view(True), con("tabbed", [view(urgent=True), view()])])])
check("urgent", F(a) != F(d) and "D:d2 f1 u" in F(d) and F(a) - F(d) == {"D:d2 f1 "})
e = tree([ws("1", [view(True), con("tabbed", [view(marks=["x"]), view()])])])
e2 = tree([ws("1", [view(True), con("tabbed", [view(marks=["y"]), view()])])])
check("mark_names_ignored", F(e) == F(e2) and F(e) != F(a))
deep = tree([ws("1", [view(True), con("tabbed", [con("splitv", [con("splith", [view()])])])])])
check("depth", "D:d4 f1 " in F(deep))
check("mark_in_path", path_of(F(tree([ws("1", [view(True, marks=["a"])])]))) == "F:Wh#1/VM#0")

# focus is only in F:
f1 = tree([ws("1", [view(True), view()])])
f2 = tree([ws("1", [view(), view(True)])])
check("focus_not_in_W", {x for x in F(f1) if x.startswith("W:")} ==
      {x for x in F(f2) if x.startswith("W:")})
f3 = tree([ws("1", [view(), con("splitv", [view(True)])])])
check("focus_path", path_of(F(f3)) == "F:Wh#2/Cv#1/V#0")

# floating, fullscreen, hidden scratchpad
fl = tree([ws("1", [view()], flt=[view(True, fullscreen_mode=2)])])
check("floating_global_fs", path_of(F(fl)) == "F:Wh#2/vF2#0")
sp = tree([ws("1", [view()])],
          scratch=[con("splith", [view(True), view()], scratchpad_state="fresh")])
fs = F(sp)
check("scratch_path", path_of(fs) == "F:scratch/chP#2/V#0")
check("scratch_shape", "S:chP(V#2)" in fs)

# held input
check("held", path_of(F(f1, "p")) == path_of(F(f1)) + "|p")
check("held_after", S._held_after(["synth ptr press BTN_LEFT", "synth touch down 1 10 10",
                                   "synth ptr release BTN_LEFT"]) == "t")
check("held_compound", S._held_after(["nop; synth ptr press BTN_LEFT, synth kbd tap KEY_A"]) == "p")
deepf = tree([ws("1", [con("splitv", [con("splith", [con("splitv", [con("splith", [
    con("splitv", [con("splith", [view(True)])])])])])])])])
check("deep_focus_cut", path_of(F(deepf)).endswith("/+"))
check("held_unplug", S._held_after(["synth ptr press BTN_LEFT", "synth touch down 1 10 10",
                                    "synth tablet pen down", "synth unplug touch",
                                    "synth remove tablet"]) == "p")

# a checkpoint file: start state subtracted, "=" reuses the previous tree
prog = Program.parse("# wlfz v1\nconnect c0\n"
                     'ctl "synth ptr press BTN_LEFT"\n'
                     "roundtrip c0\n"
                     'ctl "synth ptr release BTN_LEFT"\n'
                     "roundtrip c0\n")
start = tree([ws("1", [], focused=True)])
with tempfile.NamedTemporaryFile("w", suffix=".state", delete=False) as fp:
    fp.write("-1\t%s\n" % json.dumps(start))
    fp.write("1\t%s\n" % json.dumps(f1))
    fp.write("2\t=\n")
    fp.write("4\t=\n")
    fp.write("5\tnot json\n")
    fp.write("6\t=\n")
with open(fp.name, "ab") as fb:      # a title that isn't UTF-8
    fb.write(b'7\t{"nodes": [], "name": "\xff"}\n')
feats, sigs = S.state_features(fp.name, prog)
os.unlink(fp.name)
check("start_subtracted", not (feats & F(start)))
check("eq_held", path_of(F(f1)) + "|p" in feats and path_of(F(f1)) in feats)
# ops 1, 4 and 7 (op 2 repeats op 1's state; op 6 follows a bad line)
check("sigs", len(sigs) == 3)
check("not_utf8", "F:none" in feats)
check("missing_file", S.state_features("/nonexistent", prog) == (set(), set()))

print("\nFAILS:", FAIL)
sys.exit(1 if FAIL else 0)

#!/usr/bin/env python3
"""Unit tests (no compositor) for statecheck.py: each check on a small
GET_TREE / GET_WORKSPACES / GET_SEATS snapshot, and the states a correct
sway leaves that must not be reported."""
import copy
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../../..")))
from targets.sway import statecheck as S  # noqa: E402

FAIL = 0


def check(name, cond, detail=""):
    global FAIL
    print(("ok   " if cond else "FAIL ") + name + ("" if cond else "  " + str(detail)))
    if not cond:
        FAIL += 1


def con(i, kids=(), view=True, floating=False, layout=None, fs=0, rect=(0, 0, 100, 100),
        focus=None, sticky=False):
    n = {"id": i, "type": "floating_con" if floating else "con",
         "layout": layout or ("none" if view else "splith"), "fullscreen_mode": fs,
         "nodes": list(kids), "floating_nodes": [], "sticky": sticky,
         "rect": dict(zip(("x", "y", "width", "height"), rect)),
         "focus": [k["id"] for k in kids] if focus is None else focus}
    if view:
        n["shell"] = "xdg_shell"
    return n


def ws(i, name, out, tiling=(), floating=(), focus=None):
    kids = list(tiling) + list(floating)
    return {"id": i, "type": "workspace", "name": name, "output": out,
            "fullscreen_mode": 1, "nodes": list(tiling), "floating_nodes": list(floating),
            "focus": [k["id"] for k in kids] if focus is None else focus}


def snap(workspaces, scratch=(), seats=None, visible=None, focused=None, out_focus=None,
         outputs=True):
    wsn = {"id": 3, "type": "workspace", "name": "__i3_scratch", "fullscreen_mode": 1,
           "nodes": [], "floating_nodes": list(scratch), "focus": [c["id"] for c in scratch]}
    i3 = {"id": 2, "type": "output", "name": "__i3", "nodes": [wsn], "floating_nodes": [],
          "focus": [3]}
    out = {"id": 4, "type": "output", "name": "HEADLESS-1", "nodes": list(workspaces),
           "floating_nodes": [],
           "focus": [w["id"] for w in workspaces] if out_focus is None else out_focus}
    tree = {"id": 1, "type": "root", "name": "root", "nodes": [i3, out] if outputs else [i3],
            "floating_nodes": [], "focus": [4] if outputs else []}
    vis = visible if visible is not None else (workspaces[0]["id"] if workspaces else None)
    foc = focused if focused is not None else vis
    wl = [{"id": w["id"], "name": w["name"], "visible": w["id"] == vis,
           "focused": w["id"] == foc, "output": "HEADLESS-1"} for w in workspaces]
    if seats is None:
        seats = [{"name": "seat0", "focus": foc}]
    return {"tree": tree, "workspaces": wl, "seats": seats}


def run(s, phase="checkpoint", enabled=S.DEFAULT):
    return S.check(s, phase, enabled)


# a clean tree: a split of two views, a floating view, a hidden empty
# workspace kept by nothing is not here
clean = snap([ws(10, "1", "HEADLESS-1",
                 tiling=[con(20, [con(21), con(22)], view=False)],
                 floating=[con(23, floating=True)])])
check("clean_checkpoint", run(clean) == [], run(clean))
check("clean_post_containers_left", any(v.startswith("tree:container_left(") for v in
                                        run(clean, "post")), run(clean, "post"))
empty = snap([ws(10, "1", "HEADLESS-1")])
check("clean_post_empty", run(empty, "post") == [], run(empty, "post"))

# links
s = copy.deepcopy(clean)
s["tree"]["nodes"][1]["nodes"][0]["nodes"][0]["focus"] = [21, 99]
check("focus_not_child", "tree:focus_not_child(con)" in run(s), run(s))
s = copy.deepcopy(clean)
s["tree"]["nodes"][1]["nodes"][0]["nodes"][0]["focus"] = [21]
check("child_not_in_focus", "tree:child_not_in_focus(con)" in run(s), run(s))
s = copy.deepcopy(clean)
s["tree"]["nodes"][1]["nodes"][0]["nodes"][0]["nodes"][1]["id"] = 21
check("dup_id", "tree:dup_id" in run(s), run(s))
s = copy.deepcopy(clean)
s["tree"]["nodes"][1]["nodes"][0]["output"] = "HEADLESS-2"
check("ws_output_mismatch", "tree:ws_output_mismatch" in run(s), run(s))

# containers
s = snap([ws(10, "1", "HEADLESS-1", tiling=[con(20, [], view=False), con(22)])])
check("empty_split", "tree:empty_split(workspace)" in run(s), run(s))
s = snap([ws(10, "1", "HEADLESS-1", tiling=[con(20, [con(21)], view=True)])])
check("view_children", "tree:view_children" in run(s), run(s))
s = snap([ws(10, "1", "HEADLESS-1", tiling=[con(20, [con(21)], view=False, layout="none")])])
check("split_layout_none", "tree:split_layout_none" in run(s), run(s))
s = snap([ws(10, "1", "HEADLESS-1", tiling=[con(20, fs=1), con(21, fs=1)])])
check("fullscreen_ws_multi", "tree:fullscreen_ws_multi" in run(s), run(s))
s = snap([ws(10, "1", "HEADLESS-1", tiling=[con(20, fs=1)]),
          ws(11, "2", "HEADLESS-1", tiling=[con(21, fs=1)])])
check("fullscreen_ws_one_per_ws_ok", run(s) == [], run(s))
s = snap([ws(10, "1", "HEADLESS-1", tiling=[con(20, fs=2)])], scratch=[con(30, fs=2)])
check("fullscreen_global_multi", "tree:fullscreen_global_multi" in run(s), run(s))
# a hidden scratchpad container may be fullscreen itself (cmd_fullscreen
# works on the top one), or one inside it (a client's set_fullscreen), but
# only one per hidden container
s = snap([ws(10, "1", "HEADLESS-1")], scratch=[con(30, fs=1)])
check("scratch_top_fullscreen_ok", run(s) == [], run(s))
s = snap([ws(10, "1", "HEADLESS-1")], scratch=[con(30, [con(31, fs=1)], view=False),
                                               con(32, fs=1)])
check("scratch_child_fullscreen_ok", run(s) == [], run(s))
s = snap([ws(10, "1", "HEADLESS-1")], scratch=[con(30, [con(31, fs=1), con(33, fs=1)],
                                                   view=False)])
check("scratch_fullscreen_multi", "tree:scratch_fullscreen_multi" in run(s), run(s))
s = snap([ws(10, "1", "HEADLESS-1", floating=[con(23, floating=True, rect=(0, 25, 0, -25))])])
check("floating_size", "tree:floating_size" in run(s), run(s))
s = snap([ws(10, "1", "HEADLESS-1", floating=[con(23, floating=True, rect=(0, 0, 0, 0),
                                                 fs=1)])])
check("floating_size_fullscreen_ok", run(s) == [], run(s))
# rects are less the title bar: a short floating window may show <= 0
f = con(23, floating=True, rect=(0, 25, 75, -5))
f["deco_rect"] = {"x": 0, "y": 0, "width": 75, "height": 25}
s = snap([ws(10, "1", "HEADLESS-1", floating=[f])])
check("floating_size_deco_ok", run(s) == [], run(s))
# and in a stacked parent, every sibling's title bar
kids = [con(21 + i, rect=(0, 100, 100, -10)) for i in range(4)]
for k in kids:
    k["deco_rect"] = {"x": 0, "y": 0, "width": 100, "height": 25}
s = snap([ws(10, "1", "HEADLESS-1", tiling=[con(20, kids, view=False, layout="stacked")])])
check("tiled_stacked_deco_ok", run(s) == [], run(s))
# smaller than its title bars: sway clamps the view
s = snap([ws(10, "1", "HEADLESS-1", tiling=[
    con(20, [con(21, rect=(0, 0, 100, -4))], view=False, layout="tabbed")])])
check("tiled_negative_ok", run(s) == [], run(s))
# hidden scratchpad containers are "con" in GET_TREE, with any rect
s = snap([ws(10, "1", "HEADLESS-1")], scratch=[con(30, rect=(0, 0, -1, -1))])
check("scratch_rect_ok", run(s) == [], run(s))

# workspaces and seats
two = [ws(10, "1", "HEADLESS-1", tiling=[con(20)]), ws(11, "2", "HEADLESS-1")]
s = snap(two, out_focus=[10, 11])
check("empty_hidden_workspace", "tree:empty_hidden_workspace" in run(s, "post"), run(s, "post"))
# seat0's focus-inactive top is the empty workspace even when GET_SEATS
# says 0 (a lock or layer surface has the keyboard): it is kept
s = snap(two, seats=[{"name": "seat0", "focus": 0}], out_focus=[11, 10], focused=10)
check("empty_ws_held_by_seat0_stack", "tree:empty_hidden_workspace" not in run(s, "post"),
      run(s, "post"))
# another seat focusing it keeps it too
s = snap(two, seats=[{"name": "seat0", "focus": 20}, {"name": "seat1", "focus": 11}],
         out_focus=[10, 11])
check("empty_ws_held_by_seat1", "tree:empty_hidden_workspace" not in run(s, "post"),
      run(s, "post"))
# campaign false positive: a binding on seat1 leaves seat1 the current
# seat, so "visible" is seat1's view of the second output, while the empty
# ws 11 is still seat0's active workspace there: with several seats and
# outputs the check is skipped
w1, w2 = ws(10, "1", "HEADLESS-1", tiling=[con(20)]), ws(11, "3", "HEADLESS-2")
w3 = ws(12, "2", "HEADLESS-2", tiling=[con(21)])
s = snap([w1], seats=[{"name": "seat0", "focus": 20}])
o2 = {"id": 5, "type": "output", "name": "HEADLESS-2", "nodes": [w2, w3],
      "floating_nodes": [], "focus": [12, 11]}
s["tree"]["nodes"].append(o2)
s["tree"]["focus"] = [4, 5]
s["workspaces"] += [{"id": 11, "name": "3", "visible": False, "focused": False,
                     "output": "HEADLESS-2"},
                    {"id": 12, "name": "2", "visible": True, "focused": False,
                     "output": "HEADLESS-2"}]
check("empty_ws_two_outputs_one_seat",
      "tree:empty_hidden_workspace" in run(s, "post"), run(s, "post"))
s["seats"].append({"name": "seat1", "focus": 21})
check("empty_ws_two_outputs_two_seats_skipped",
      "tree:empty_hidden_workspace" not in run(s, "post"), run(s, "post"))
# another seat without focus may hold it: not reported
s = snap(two, seats=[{"name": "seat0", "focus": 20}, {"name": "seat1", "focus": 0}],
         out_focus=[10, 11])
check("empty_ws_unknown_hold", "tree:empty_hidden_workspace" not in run(s, "post"),
      run(s, "post"))
s = snap([ws(10, "1", "HEADLESS-1")], seats=[{"name": "seat0", "focus": 77}])
check("focus_not_in_tree", "seat:focus_not_in_tree" in run(s), run(s))
s = copy.deepcopy(clean)
s["tree"]["nodes"][1]["nodes"][0]["nodes"][0]["nodes"][0]["focused"] = True
s["tree"]["nodes"][1]["nodes"][0]["nodes"][0]["nodes"][1]["focused"] = True
check("focused_count", "tree:focused_count" in run(s), run(s))
# no output: seat focus on the fallback output's workspace, not in GET_TREE
s = snap([], seats=[{"name": "seat0", "focus": 77}], outputs=False)
check("no_output_focus_ok", run(s, "post") == [], run(s, "post"))

s = snap([ws(10, "1", "HEADLESS-1", tiling=[con(20)]), ws(11, "2", "HEADLESS-1",
                                                       tiling=[con(21)])],
         visible=10, focused=11)
check("focused_ws_hidden", "tree:focused_ws_hidden" in run(s), run(s))
s["seats"].append({"name": "seat1", "focus": 20})
check("focused_ws_hidden_two_seats_ok", "tree:focused_ws_hidden" not in run(s), run(s))
s = snap([ws(10, "1", "HEADLESS-1", tiling=[con(20)])], scratch=[con(30)],
         seats=[{"name": "seat0", "focus": 30}])
check("focus_in_scratchpad", "seat:focus_in_scratchpad" in run(s), run(s))
s = snap([ws(10, "1", "HEADLESS-1", tiling=[con(20)])],
         scratch=[con(30, [con(31)], view=False, fs=2)], seats=[{"name": "seat0", "focus": 31}])
check("focus_in_scratchpad_global_fs_ok", run(s) == [], run(s))
s = snap([ws(10, "1", "HEADLESS-1", tiling=[con(20)]), ws(11, "1", "HEADLESS-1",
                                                       tiling=[con(21)])])
check("ws_name_dup", "tree:ws_name_dup" in run(s), run(s))
s = copy.deepcopy(clean)
s["tree"]["nodes"][1]["nodes"][0]["nodes"][0]["nodes"][0]["marks"] = ["a"]
s["tree"]["nodes"][1]["nodes"][0]["floating_nodes"][0]["marks"] = ["a", "b"]
check("mark_dup", "tree:mark_dup" in run(s), run(s))
s = snap([])
check("output_no_workspace", "tree:output_no_workspace" in run(s), run(s))

# a floating container on a stacked workspace: its siblings are the
# floating list, not the tiling one
f = con(23, floating=True, rect=(0, 25, 75, -5))
f["deco_rect"] = {"x": 0, "y": 0, "width": 75, "height": 25}
w = ws(10, "1", "HEADLESS-1", tiling=[con(20), con(21), con(22)], floating=[f])
w["layout"] = "stacked"
s = snap([w])
check("floating_on_stacked_ws_ok", run(s) == [], run(s))
f["rect"]["height"] = -30
check("floating_on_stacked_ws_size", "tree:floating_size" in run(s), run(s))
s = snap([ws(10, "1", "HEADLESS-1", tiling=[con(20)]), ws(11, "2", "HEADLESS-1")],
         out_focus=[10, 11])
s["seats"] = None
check("no_seats_no_ws_report", "tree:empty_hidden_workspace" not in run(s, "post"),
      run(s, "post"))

# strict IPC JSON: NaN and Infinity parse, but are reported by field
bad = set()
v = S.loads(b'{"a": [{"percent": NaN, "rect": {"x": 1}}], "b": -Infinity, "c": 1.5}', bad)
check("loads_nonfinite_parses", v["a"][0]["rect"]["x"] == 1 and v["c"] == 1.5, v)
check("loads_nonfinite_fields", bad == {"percent", "b"}, bad)
bad = set()
S.loads(b'{"name": "ok \\u00e9", "percent": 0.5, "n": null}', bad)
check("loads_valid_clean", bad == set(), bad)
bad = set()
v = S.loads(b'{"name": "\xff"}', bad)
check("loads_utf8", bad == {"utf8"} and v["name"] == "\ufffd", (bad, v))
bad = set()
try:
    S.loads(b'{"a": ', bad)
    check("loads_syntax_raises", False)
except ValueError:
    check("loads_syntax_raises", bad == {"syntax"}, bad)
bad = set()
try:
    S.loads(b'{"percent": NaN, "a": ', bad)
    check("loads_nonfinite_and_syntax_raises", False)
except ValueError:
    check("loads_nonfinite_and_syntax_raises", bad == {"syntax"}, bad)


def fake_ipc(bodies):
    """instance.ipc_request on canned reply bodies"""
    def ipc(t, timeout=None, problems=None):
        try:
            return S.loads(bodies[t], problems)
        except (KeyError, ValueError):
            return None
    return ipc


sn = S.snapshot(fake_ipc({S.IPC_GET_TREE: b'{"id": 1, "type": "root", "percent": NaN}',
                          S.IPC_GET_WORKSPACES: b"[]", S.IPC_GET_SEATS: b"[]"}))
check("snapshot_invalid_json", sn["invalid_json"] == ["percent"] and
      "ipc:invalid_json(percent)" in run(sn), sn)
sn = S.snapshot(fake_ipc({S.IPC_GET_TREE: b'{"id": 1, "nodes": [', S.IPC_GET_WORKSPACES: b"[]",
                          S.IPC_GET_SEATS: b"[]"}))
check("snapshot_syntax_only", sn["tree"] is None and run(sn) == ["ipc:invalid_json(syntax)"],
      sn)
check("snapshot_no_reply", S.snapshot(fake_ipc({})) is None)
s = snap([ws(10, "1", "HEADLESS-1")])
s["invalid_json"] = ["utf8"]
check("invalid_utf8", run(s) == ["ipc:invalid_utf8"], run(s))
check("invalid_json_off", run(s, enabled=S.names("-invalid_utf8")) == [],
      run(s, enabled=S.names("-invalid_utf8")))


# geometry: a workspace 1000x800 at 0,0 and a horizontal split in it
def gws(tiling=(), floating=()):
    w = ws(10, "1", "HEADLESS-1", tiling=tiling, floating=floating)
    w["rect"] = {"x": 0, "y": 0, "width": 1000, "height": 800}
    w["layout"] = "splith"
    return w


def gcon(i, rect, pct, **kw):
    c = con(i, rect=rect, **kw)
    c["percent"] = pct
    return c


s = snap([gws([gcon(20, (0, 0, 500, 800), 0.5), gcon(21, (500, 0, 500, 800), 0.5)])])
check("geom_clean", run(s) == [], run(s))
# swaywm/sway#7076: NaN fractions spread on arrange; rects are INT_MIN
INT_MIN = -2147483648
v76 = snap([gws([gcon(20, (0, 25, INT_MIN, 775), float("nan")),
                 gcon(21, (INT_MIN, 25, INT_MIN, 775), float("nan"))])])
v76["invalid_json"] = ["percent"]
check("geom_7076", run(v76) == ["ipc:invalid_json(percent)"], run(v76))
s = snap([gws([gcon(20, (0, 0, 1000, 800), 1.0)])])
s["tree"]["nodes"][1]["nodes"][0]["nodes"][0]["rect"]["x"] = 1 << 30
check("rect_range", run(s) == ["tree:rect_range(con)"], run(s))
s["tree"]["nodes"][1]["nodes"][0]["nodes"][0]["rect"]["x"] = (1 << 30) - 1
check("rect_range_below", run(s) == [], run(s))
s = snap([gws(floating=[gcon(23, (0, 0, 100, 100), None, floating=True)])])
# a floating window as big as its client asks (floating_maximum_size -1 x -1)
s["tree"]["nodes"][1]["nodes"][0]["floating_nodes"][0]["rect"]["width"] = 1 << 30
check("rect_range_floating_size", run(s) == [], run(s))
s["tree"]["nodes"][1]["nodes"][0]["floating_nodes"][0]["rect"]["x"] = INT_MIN
check("rect_range_floating_int_min", run(s) == ["tree:rect_range(floating_con)"], run(s))
big = gcon(21, (0, 0, 1500, 800), 1.5)
s = snap([gws([gcon(20, (0, 0, 1000, 800), 1.0, kids=[big], view=False)])])
check("percent_range", run(s) == ["tree:percent_range(splith)"], run(s))
fs = gcon(22, (0, 0, 1000, 800), 1.0, fs=1)
s = snap([gws([gcon(20, (0, 0, 1000, 800), 1.0, kids=[big], view=False), fs])])
check("percent_range_behind_fullscreen", run(s) == [], run(s))
# a hidden scratchpad container that is global fullscreen: arrange_root
# lays out only it
s = snap([gws([gcon(20, (0, 0, 1000, 800), 1.0, kids=[big], view=False)])],
         scratch=[con(30, floating=True, fs=2)])
check("percent_range_global_fullscreen", run(s) == [], run(s))
s = snap([gws([gcon(20, (0, 0, 1000, 800), 1.0, kids=[big], view=False)])])
s["tree"]["nodes"][1]["power"] = False
check("percent_range_powered_off", run(s) == [], run(s))
neg = gcon(21, (0, 0, 1000, -20), -0.03)
s = snap([gws([gcon(20, (0, 0, 1000, 800), 1.0, kids=[neg], view=False)])])
check("percent_range_negative_size", run(s) == [], run(s))
s = snap([gws(floating=[gcon(23, (0, 0, 2000, 900), 2.25, floating=True)])])
check("percent_range_floating", run(s) == [], run(s))
s = snap([gws([gcon(20, (0, 0, 600, 800), 0.6), gcon(21, (400, 0, 600, 800), 0.6)])])
check("percent_sum", run(s) == ["tree:percent_sum"], run(s))
w = s["tree"]["nodes"][1]["nodes"][0]
w["nodes"].append(gcon(22, (0, 0, 1000, 800), 1.0, fs=1))
w["focus"].append(22)
check("percent_sum_behind_fullscreen", run(s) == [], run(s))

# selection
check("names_default", S.names("default") == S.DEFAULT)
check("names_none", S.names("none") == frozenset())
check("names_minus", "empty_split" not in S.names("-empty_split") and
      "dup_id" in S.names("-empty_split"))
check("names_list", S.names("dup_id,empty_split") == {"dup_id", "empty_split"})
check("names_default_minus", S.names("default,-dup_id") == S.DEFAULT - {"dup_id"})
check("names_all", S.names("all") == frozenset(S.CHECKS))
try:
    S.names("-nope")
    check("names_unknown_minus_raises", False)
except ValueError:
    check("names_unknown_minus_raises", True)
try:
    S.names("nope")
    check("names_unknown_raises", False)
except ValueError:
    check("names_unknown_raises", True)
s = snap([ws(10, "1", "HEADLESS-1", tiling=[con(20, [], view=False)])])
check("disabled_check_silent", run(s, enabled=S.names("-empty_split")) == [],
      run(s, enabled=S.names("-empty_split")))

print("\nFAILS:", FAIL)
sys.exit(1 if FAIL else 0)

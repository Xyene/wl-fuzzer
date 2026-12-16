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
                 tiling=[con(20, [con(21, rect=(0, 0, 50, 100)),
                                  con(22, rect=(50, 0, 50, 100))], view=False,
                             rect=(0, 0, 100, 100))],
                 floating=[con(23, floating=True)])])
clean["tree"]["nodes"][1]["nodes"][0]["rect"] = {"x": 0, "y": 0, "width": 100, "height": 100}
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
check("rect_range", run(s, enabled=S.names("rect_range")) == ["tree:rect_range(con)"],
      run(s, enabled=S.names("rect_range")))
s["tree"]["nodes"][1]["nodes"][0]["nodes"][0]["rect"]["x"] = (1 << 30) - 1
check("rect_range_below", run(s, enabled=S.names("rect_range")) == [],
      run(s, enabled=S.names("rect_range")))
s = snap([gws(floating=[gcon(23, (0, 0, 100, 100), None, floating=True)])])
# a floating window as big as its client asks (floating_maximum_size -1 x -1)
s["tree"]["nodes"][1]["nodes"][0]["floating_nodes"][0]["rect"]["width"] = 1 << 30
check("rect_range_floating_size", run(s) == [], run(s))
s["tree"]["nodes"][1]["nodes"][0]["floating_nodes"][0]["rect"]["x"] = INT_MIN
check("rect_range_floating_int_min", run(s) == ["tree:rect_range(floating_con)"], run(s))
big = gcon(21, (0, 0, 1500, 800), 1.5)
s = snap([gws([gcon(20, (0, 0, 1000, 800), 1.0, kids=[big], view=False)])])
check("percent_range", "tree:percent_range(splith)" in run(s), run(s))
check("layout_bounds_fires", "tree:layout_bounds(splith)" in run(s), run(s))
check("layout_tiling_end_fires", "tree:layout_tiling(splith_end)" in run(s), run(s))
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
check("percent_sum", "tree:percent_sum" in run(s), run(s))
check("layout_tiling_overlap_fires", "tree:layout_tiling(splith_overlap)" in run(s), run(s))
w = s["tree"]["nodes"][1]["nodes"][0]
w["nodes"].append(gcon(22, (0, 0, 1000, 800), 1.0, fs=1))
w["focus"].append(22)
check("percent_sum_behind_fullscreen", run(s) == [], run(s))

# layout_tiling: constant inner gap ok, non-constant gap fires, splitv ok/bad, window_rect_bounds
s = snap([gws([gcon(20, (0, 0, 320, 800), 0.32),
               gcon(21, (340, 0, 320, 800), 0.32),
               gcon(22, (680, 0, 320, 800), 0.32)])])
check("layout_tiling_const_gap_ok", run(s) == [], run(s))
s = snap([gws([gcon(20, (0, 0, 320, 800), 0.32),
               gcon(21, (330, 0, 320, 800), 0.32),
               gcon(22, (680, 0, 320, 800), 0.32)])])
check("layout_tiling_bad_gap", "tree:layout_tiling(splith_gap)" in run(s), run(s))
wsv = gws([gcon(20, (0, 0, 1000, 400), 0.5), gcon(21, (0, 400, 1000, 400), 0.5)])
wsv["layout"] = "splitv"
check("layout_tiling_splitv_ok", run(snap([wsv])) == [], run(snap([wsv])))
wsv2 = gws([gcon(20, (0, 0, 990, 400), 0.5), gcon(21, (0, 400, 1000, 400), 0.5)])
wsv2["layout"] = "splitv"
check("layout_tiling_splitv_cross", "tree:layout_tiling(splitv_cross)" in run(snap([wsv2])),
      run(snap([wsv2])))
s = snap([gws([gcon(20, (0, 0, 1000, 800), 1.0)])])
s["tree"]["nodes"][1]["nodes"][0]["nodes"][0]["window_rect"] = {"x": 0, "y": 0, "width": 1000, "height": 800}
check("window_rect_ok", run(s) == [], run(s))
s["tree"]["nodes"][1]["nodes"][0]["nodes"][0]["window_rect"] = {"x": 10, "y": 0, "width": 1000, "height": 800}
check("window_rect_overflow", "tree:window_rect_bounds(con)" in run(s), run(s))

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

# for_window_size
def fw_snap(rect=(128, -6, 200, 150), deco_h=0, app_id="wlfz.w1", title="wlfz w1",
            floating=True, fs=0, in_scratch=False, ws_rect=(0, 0, 1280, 800),
            scratch_state="fresh"):
    c = con(23, floating=floating, rect=rect, fs=fs)
    c["app_id"] = app_id
    c["name"] = title
    c["scratchpad_state"] = scratch_state
    c["deco_rect"] = {"x": 0, "y": 0, "width": rect[2], "height": deco_h}
    w = ws(10, "1", "HEADLESS-1",
           tiling=[] if (floating or in_scratch) else [c],
           floating=[c] if (floating and not in_scratch) else [])
    w["rect"] = dict(zip(("x", "y", "width", "height"), ws_rect))
    s = snap([w], scratch=[c] if in_scratch else [])
    s["tree"]["nodes"][1]["rect"] = dict(zip(("x", "y", "width", "height"), ws_rect))
    return s


BASE_PROG = """# wlfz v1
connect c0
bind c0 comp wl_compositor 6
bind c0 shm wl_shm 1
bind c0 wm xdg_wm_base 5
req comp.create_surface new:s
req wm.get_xdg_surface new:xs o:s
req xs.get_toplevel new:tl
req tl.set_app_id s:"wlfz.w1"
req s.commit
roundtrip c0
req xs.ack_configure u:$ev!:xs.configure.0
req shm.create_pool new:pool h:shm:120000 i:120000
req pool.create_buffer new:buf i:0 i:200 i:150 i:800 u:1
req s.attach o:buf i:0 i:0
req s.commit
roundtrip c0
ctl "[con_mark=\\"wlfz_r1\\"] scratchpad show"
roundtrip c0
"""

CFG_8018 = (
    'for_window [app_id="wlfz.w1"] floating enable, resize set 80ppt 70ppt, '
    'move position 10ppt -6px, mark wlfz_r1, move scratchpad\n'
)
ctx_8018 = S.for_window_context(CFG_8018, BASE_PROG)
check("fw_8018_fires",
      S.check(fw_snap((128, -6, 200, 150)), "checkpoint", S.DEFAULT, ctx=ctx_8018)
      == ["tree:for_window_size(scratchpad)"])
check("fw_8018_exact_ok",
      S.check(fw_snap((128, -6, 1024, 560)), "checkpoint", S.DEFAULT, ctx=ctx_8018) == [])
check("fw_8018_ssd_deco_ok",
      S.check(fw_snap((128, 19, 1024, 535), deco_h=25), "checkpoint", S.DEFAULT, ctx=ctx_8018) == [])
check("fw_8018_tol_2px_ok",
      S.check(fw_snap((128, -6, 1022, 562)), "checkpoint", S.DEFAULT, ctx=ctx_8018) == [])
check("fw_8018_hidden_scratch_ok",
      S.check(fw_snap((128, -6, 200, 150), in_scratch=True), "checkpoint", S.DEFAULT, ctx=ctx_8018) == [])
check("fw_8018_tiled_ok",
      S.check(fw_snap((0, 0, 1280, 800), floating=False), "checkpoint", S.DEFAULT, ctx=ctx_8018) == [])
check("fw_8018_fullscreen_ok",
      S.check(fw_snap((0, 0, 1280, 800), fs=1), "checkpoint", S.DEFAULT, ctx=ctx_8018) == [])
check("fw_8018_disabled_ok",
      S.check(fw_snap((128, -6, 200, 150)), "checkpoint", S.names("-for_window_size"), ctx=ctx_8018) == [])
check("fw_8018_post_ignored",
      "tree:for_window_size(scratchpad)" not in
      S.check(fw_snap((128, -6, 200, 150)), "post", S.DEFAULT, ctx=ctx_8018))

CFG_DIRECT = 'for_window [app_id="wlfz.w1"] floating enable, resize set 600 px 400 px\n'
ctx_dir = S.for_window_context(CFG_DIRECT, BASE_PROG)
check("fw_direct_fires",
      S.check(fw_snap((0, 0, 200, 150), scratch_state="none"), "checkpoint", S.DEFAULT, ctx=ctx_dir)
      == ["tree:for_window_size(direct)"])
check("fw_direct_ok",
      S.check(fw_snap((0, 0, 600, 400), scratch_state="none"), "checkpoint", S.DEFAULT, ctx=ctx_dir) == [])

# floating_maximum_size / floating_minimum_size clamping
CFG_CLAMP = (
    "floating_minimum_size 200 x 150\n"
    "floating_maximum_size 800 x 500\n"
    + CFG_8018
)
ctx_clamp = S.for_window_context(CFG_CLAMP, BASE_PROG)
check("fw_clamped_ok",
      S.check(fw_snap((0, 0, 800, 500)), "checkpoint", S.DEFAULT, ctx=ctx_clamp) == [])
check("fw_clamped_wrong_fires",
      S.check(fw_snap((0, 0, 200, 150)), "checkpoint", S.DEFAULT, ctx=ctx_clamp)
      == ["tree:for_window_size(scratchpad)"])

# later border rule invalidates; earlier border rule does not
ctx_border_after = S.for_window_context(
    CFG_DIRECT + 'for_window [floating] border normal 2\n', BASE_PROG)
check("fw_border_after_skipped",
      S.check(fw_snap((0, 0, 200, 150), scratch_state="none"), "checkpoint", S.DEFAULT,
              ctx=ctx_border_after) == [])
ctx_border_before = S.for_window_context(
    'for_window [app_id=".*"] border pixel 2\n' + CFG_DIRECT, BASE_PROG)
check("fw_border_before_fires",
      S.check(fw_snap((0, 0, 200, 150), scratch_state="none"), "checkpoint", S.DEFAULT,
              ctx=ctx_border_before) == ["tree:for_window_size(direct)"])
# earlier [floating] border rule re-triggers on `mark` (mark.c -> view_execute_criteria)
ctx_floating_border_mark = S.for_window_context(
    'for_window [floating] border normal 2\n' + CFG_8018, BASE_PROG)
check("fw_floating_border_retrigger_on_mark_skipped",
      S.check(fw_snap((254, 200, 1028, 562), deco_h=25), "checkpoint", S.DEFAULT,
              ctx=ctx_floating_border_mark) == [])

# ctl commands that legitimately alter size / floating state suppress the check
for cmd in ('resize set 300 300', 'floating toggle', 'fullscreen enable',
            'border normal 2', 'synth ptr drag BTN_LEFT @focused:corner:br by 40 40'):
    c = S.for_window_context(CFG_8018, BASE_PROG + 'ctl "%s"\n' % cmd)
    check("fw_ctl_skip_%s" % cmd.split()[0],
          S.check(fw_snap((128, -6, 200, 150)), "checkpoint", S.DEFAULT, ctx=c) == [])

# client-driven resize / hints suppress the check; re-committing same buffer does not
for label, extra in (
    ("min_size", "req tl.set_min_size i:200 i:150\n"),
    ("max_size", "req tl.set_max_size i:400 i:300\n"),
    ("new_buf", "req pool.create_buffer new:buf2 i:0 i:180 i:120 i:720 u:1\nreq s.attach o:buf2 i:0 i:0\nreq s.commit\n"),
    ("win_geom", "req xs.set_window_geometry i:0 i:0 i:180 i:120\nreq s.commit\n"),
    ("buf_scale", "req s.set_buffer_scale i:2\nreq s.commit\n"),
):
    c = S.for_window_context(CFG_8018, BASE_PROG + extra)
    check("fw_client_skip_%s" % label,
          S.check(fw_snap((128, -6, 200, 150)), "checkpoint", S.DEFAULT, ctx=c) == [])

ctx_same_commit = S.for_window_context(
    CFG_8018, BASE_PROG + "req xs.ack_configure u:$ev:xs.configure.0\nreq s.commit\n")
check("fw_same_buf_commit_still_fires",
      S.check(fw_snap((128, -6, 200, 150)), "checkpoint", S.DEFAULT, ctx=ctx_same_commit)
      == ["tree:for_window_size(scratchpad)"])
check("fw_limits_dirty_skipped",
      S.check(fw_snap((128, -6, 200, 150)), "checkpoint", S.DEFAULT,
              ctx=S.for_window_context(CFG_8018, BASE_PROG, limits_dirty=True)) == [])

# ctl_resize_size expected-size ledger
prog_ctl_rs = BASE_PROG + 'ctl "[app_id=\\"wlfz.w1\\"] resize set 500 350"\nroundtrip c0\n'
ctx_ctl_rs = S.for_window_context("", prog_ctl_rs)
check("ctl_resize_size_fires",
      S.check(fw_snap((100, 100, 200, 150)), "checkpoint", S.DEFAULT, ctx=ctx_ctl_rs)
      == ["tree:ctl_resize_size"])
check("ctl_resize_size_exact_ok",
      S.check(fw_snap((100, 100, 500, 350)), "checkpoint", S.DEFAULT, ctx=ctx_ctl_rs) == [])
check("ctl_resize_size_deco_ok",
      S.check(fw_snap((100, 125, 500, 325), deco_h=25), "checkpoint", S.DEFAULT, ctx=ctx_ctl_rs) == [])
prog_ctl_after = prog_ctl_rs + 'ctl "floating toggle"\n'
ctx_ctl_after = S.for_window_context("", prog_ctl_after)
check("ctl_resize_size_invalidated_by_later_op",
      S.check(fw_snap((100, 100, 200, 150)), "checkpoint", S.DEFAULT, ctx=ctx_ctl_after) == [])

# keyboard-focus delivery check
fsnap = fw_snap((100, 100, 400, 300), app_id="wlfz.w1")
fsnap["seats"] = [{"name": "seat0", "focus": 23}]
check("focus_probe_allowed", S.can_focus_probe(fsnap, BASE_PROG))
check("focus_probe_skip_lock", not S.can_focus_probe(fsnap, "bind c0 lk ext_session_lock_manager_v1 1\n"))
res_ok = [{"focus": {"probe_clients": ["c0"], "app_ids": {"c0": ["wlfz.w1"], "c1": ["wlfz.w2"]},
                     "grab_proto": False}}]
res_leak = [{"focus": {"probe_clients": ["c1"], "app_ids": {"c0": ["wlfz.w1"], "c1": ["wlfz.w2"]},
                       "grab_proto": False}}]
res_grab = [{"focus": {"probe_clients": ["c1"], "app_ids": {"c0": ["wlfz.w1"], "c1": ["wlfz.w2"]},
                       "grab_proto": True}}]
check("focus_delivery_ok", S.check_focus_delivery(fsnap, res_ok, BASE_PROG) == [])
check("focus_delivery_leak", S.check_focus_delivery(fsnap, res_leak, BASE_PROG) == ["focus:leak(wlfz.w1)"])
check("focus_delivery_grab_skipped", S.check_focus_delivery(fsnap, res_grab, BASE_PROG) == [])

# keyboard-focus state check (kbd_focus_mismatch): sway's focus against the
# client's kbd report
def kview(i, app_id, title, pid=77, shell="xdg_shell"):
    n = con(i)
    n.update({"shell": shell, "pid": pid, "app_id": app_id, "name": title})
    return n


def ksnap(focus, views=None, seats=1):
    views = views if views is not None else [kview(10, "wlfz.f", "wlfz f"),
                                             kview(11, "wlfz.w", "wlfz w")]
    return snap([ws(5, "1", "HEADLESS-1", tiling=list(views))],
                seats=[{"name": "seat%d" % i, "focus": focus} for i in range(seats)])


def kres(held=(), clients=("c0",), stable=True, grab=False, tops=None, **kw):
    tops = tops if tops is not None else [("wlfz.f", "wlfz f"), ("wlfz.w", "wlfz w")]
    kbd = {"pid": 77, "stable": stable, "grab": grab, "full": False,
           "unnamed": kw.pop("unnamed", False), "clients": list(clients),
           "held": [dict(h, client=h.get("client", "c0")) for h in held],
           "toplevels": [{"client": "c0", "role": "toplevel", "app_id": a, "title": t}
                         for a, t in tops]}
    return [dict({"kbd": kbd, "tainted": []}, **kw)]


HELD_F = {"role": "toplevel", "app_id": "wlfz.f", "title": "wlfz f"}
HELD_W = {"role": "toplevel", "app_id": "wlfz.w", "title": "wlfz w"}
KM = "kbd:focus_mismatch(%s)"
check("kbd_in_default", "kbd_focus_mismatch" in S.DEFAULT)
check("kbd_ok", S.check_kbd_focus(ksnap(10), kres([HELD_F])) == [])
check("kbd_other_view", S.check_kbd_focus(ksnap(10), kres([HELD_W])) == [KM % "other_view"])
check("kbd_no_enter", S.check_kbd_focus(ksnap(10), kres([])) == [KM % "no_enter"])
check("kbd_held_ws", S.check_kbd_focus(ksnap(5), kres([HELD_W])) == [KM % "held_ws"])
check("kbd_ws_focus_none_held_ok", S.check_kbd_focus(ksnap(5), kres([])) == [])
check("kbd_disabled", S.check_kbd_focus(ksnap(10), kres([HELD_W]),
                                        enabled=S.names("-kbd_focus_mismatch")) == [])
check("kbd_skip_unstable", S.check_kbd_focus(ksnap(10), kres([HELD_W], stable=False)) == [])
check("kbd_skip_popup_grab", S.check_kbd_focus(ksnap(10), kres([HELD_W], grab=True)) == [])
check("kbd_skip_no_keyboard", S.check_kbd_focus(ksnap(10), kres([], clients=())) == [])
check("kbd_skip_x11_or_create", S.check_kbd_focus(ksnap(10), kres([]),
      "x11 create x0 m0 root 0 0 50 50 or\nx11 map m0\n") == [])
check("kbd_skip_x11_or_attr", S.check_kbd_focus(ksnap(10), kres([]),
      "x11 create x0 m0 root 0 0 50 50\nx11 attr m0 or=1\n") == [])
check("kbd_x11_no_or", S.check_kbd_focus(ksnap(10), kres([]),
      "x11 create x0 m0 root 0 0 50 50 bw=1\nx11 attr m0 or=0\n") == [KM % "no_enter"])
check("kbd_tainted_other_conn_ok", S.check_kbd_focus(ksnap(10), kres([HELD_W], tainted=["c1"]))
      == [KM % "other_view"])
check("kbd_skip_lock_prog", S.check_kbd_focus(
    ksnap(10), kres([]), "bind c0 lk ext_session_lock_manager_v1 1\n") == [])
check("kbd_skip_lock_left", S.check_kbd_focus(ksnap(10), kres([]), lock_left=True) == [])
check("kbd_two_seats_seat0", S.check_kbd_focus(ksnap(10, seats=2), kres([HELD_W]))
      == [KM % "other_view"])
check("kbd_skip_two_seats_unnamed", S.check_kbd_focus(ksnap(10, seats=2),
                                                      kres([HELD_W], unnamed=True)) == [])
check("kbd_skip_focus_not_node", S.check_kbd_focus(ksnap(0), kres([HELD_W])) == [])
check("kbd_skip_layer_held", S.check_kbd_focus(ksnap(10), kres([{"role": "layer"}])) == [])
check("kbd_skip_other_client_view", S.check_kbd_focus(
    ksnap(10, [kview(10, "wlfz.f", "wlfz f", pid=78), kview(11, "wlfz.w", "wlfz w")]),
    kres([HELD_W])) == [])
check("kbd_skip_xwayland_view", S.check_kbd_focus(
    ksnap(10, [kview(10, None, "x", shell="xwayland"), kview(11, "wlfz.w", "wlfz w")]),
    kres([HELD_W])) == [])
check("kbd_skip_ambiguous_key", S.check_kbd_focus(
    ksnap(10, [kview(10, "wlfz.f", "t"), kview(11, "wlfz.f", "t")]),
    kres([], tops=[("wlfz.f", "t"), ("wlfz.f", "t")])) == [])
check("kbd_skip_non_ascii_key", S.check_kbd_focus(
    ksnap(10, [kview(10, "wlfz.f", "\u2713"), kview(11, "wlfz.w", "wlfz w")]),
    kres([], tops=[("wlfz.f", "\u00e2\u009c\u0093"), ("wlfz.w", "wlfz w")])) == [])
nout = ksnap(10)
nout["tree"]["nodes"] = [o for o in nout["tree"]["nodes"] if o.get("name") == "__i3"]
check("kbd_skip_no_output", S.check_kbd_focus(nout, kres([HELD_W])) == [])

# keymap delivery check (kbd_keymap_stale): the client's keymap report
# against the checkpoint's seat devices
VKDEV = {"type": "keyboard", "name": "wlr_virtual_keyboard_v1"}
SYNTHDEV = {"type": "keyboard", "name": "wlfz synth kbd 0"}


def kmsnap(devices=(VKDEV,), seats=1):
    s = snap([ws(5, "1", "HEADLESS-1")])
    s["seats"] = [{"name": "seat%d" % i, "focus": 5, "devices": list(devices) if i == 0 else []}
                  for i in range(seats)]
    return s


def kmres(stale=({"got": 1, "want": 0},), vks=1, raw=False, final=True):
    return [{"keymap": {"vks": vks, "raw": raw, "final": final, "judged": 1,
                        "stale": [dict(e, op=7, client="c0") for e in stale]}}]


KS = "kbd:keymap_stale(%s)"
check("keymap_in_default", "kbd_keymap_stale" in S.DEFAULT)
check("keymap_stale_no_keymap", S.check_kbd_keymap(kmsnap(), kmres()) == [KS % "no_keymap"])
check("keymap_stale_xkb", S.check_kbd_keymap(kmsnap(), kmres([{"got": 0, "want": 1}]))
      == [KS % "xkb"])
check("keymap_stale_both", S.check_kbd_keymap(
    kmsnap(), kmres([{"got": 1, "want": 0}, {"got": 0, "want": 1}]))
      == [KS % "no_keymap", KS % "xkb"])
check("keymap_ok", S.check_kbd_keymap(kmsnap(), kmres(())) == [])
check("keymap_no_report", S.check_kbd_keymap(kmsnap(), [{}]) == [])
check("keymap_disabled", S.check_kbd_keymap(kmsnap(), kmres(),
                                           enabled=S.names("-kbd_keymap_stale")) == [])
check("keymap_vk_gone_ok", S.check_kbd_keymap(kmsnap(()), kmres()) == [KS % "no_keymap"])
check("keymap_two_seats_one_kbd", S.check_kbd_keymap(kmsnap(seats=2), kmres())
      == [KS % "no_keymap"])
check("keymap_skip_synth_present", S.check_kbd_keymap(kmsnap((VKDEV, SYNTHDEV)), kmres()) == [])
check("keymap_skip_other_only", S.check_kbd_keymap(kmsnap((SYNTHDEV,)), kmres()) == [])
check("keymap_skip_two_vks", S.check_kbd_keymap(kmsnap((VKDEV, VKDEV)), kmres()) == [])
check("keymap_skip_many_vks_made", S.check_kbd_keymap(kmsnap(), kmres(vks=2)) == [])
check("keymap_skip_raw", S.check_kbd_keymap(kmsnap(), kmres(raw=True)) == [])
check("keymap_skip_not_final", S.check_kbd_keymap(kmsnap(), kmres(final=False)) == [])
check("keymap_skip_no_seats", S.check_kbd_keymap(dict(kmsnap(), seats=None), kmres()) == [])
for cmd in ("synth kbd tap KEY_A", "synth kbd2 press KEY_B", "synth add kbd", "synth reset",
            "synth remove kbd", "synth unplug all", "seat seat0 attach *",
            "input type:keyboard xkb_layout de", "reload"):
    check("keymap_skip_ctl_" + "_".join(cmd.split()[:2]).replace("*", "x"),
          S.check_kbd_keymap(kmsnap(), kmres(), 'ctl "%s"\n' % cmd) == [])
check("keymap_ctl_ptr_ok", S.check_kbd_keymap(kmsnap(), kmres(),
      'ctl "synth ptr move 10 10"\nctl "floating enable"\n') == [KS % "no_keymap"])

# frame-callback liveness checks
fr_snap = fw_snap((100, 100, 400, 300), app_id="wlfz.w1")
fr_snap["tree"]["nodes"][1]["nodes"][0]["floating_nodes"][0]["visible"] = True
fr_snap["tree"]["nodes"][1]["nodes"][0]["floating_nodes"][0]["window_rect"] = {
    "x": 0, "y": 0, "width": 400, "height": 300}
fr_prog = BASE_PROG + "req s.frame new:cb\nreq s.damage_buffer i:0 i:0 i:10 i:10\nreq s.commit\n"
check("frame_can_check", S.can_frame_check(fr_snap, fr_prog))
check("frame_done_ok", S.check_frame_liveness(
    fr_snap, [{"frames": [{"client": "c0", "app_id": "wlfz.w1", "done": True, "commit_op": 15}]}],
    fr_prog) == [])
check("frame_stuck_fires", S.check_frame_liveness(
    fr_snap, [{"frames": [{"client": "c0", "app_id": "wlfz.w1", "done": False, "commit_op": 15}]}],
    fr_prog) == ["frame:stuck"])
sc_snap = fw_snap((100, 100, 400, 300), app_id="wlfz.w1", in_scratch=True)
sc_prog = 'connect c0\nctl "move scratchpad"\nreq s.frame new:cb\nreq s.commit\n'
check("frame_hidden_done_fires", S.check_frame_liveness(
    sc_snap, [{"frames": [{"client": "c0", "app_id": "wlfz.w1", "done": True,
                           "commit_op": 3, "since_ctl_ms": 300}]}],
    sc_prog) == ["frame:hidden_done"])
check("frame_hidden_done_txn_window_ok", S.check_frame_liveness(
    sc_snap, [{"frames": [{"client": "c0", "app_id": "wlfz.w1", "done": True,
                           "commit_op": 3, "since_ctl_ms": 50}]}],
    sc_prog) == [])
check("frame_hidden_undone_ok", S.check_frame_liveness(
    sc_snap, [{"frames": [{"client": "c0", "app_id": "wlfz.w1", "done": False, "commit_op": 3}]}],
    sc_prog) == [])

# invalid-enum client check and IPC surfacing detection
from harness import checkpoint as CP
check("invalid_enum_in_default", "invalid_enum" in S.DEFAULT)
en_res = [{"enum_accepted": [
    {"iface": "wp_color_representation_surface_v1", "request": "set_chroma_location",
     "arg": "chroma_location", "value": 99, "version": 1, "op_index": 5}
]}]
check("invalid_enum_client_violation",
      CP.client_violations(en_res, S.names("default")) ==
      ["enum:wp_color_representation_surface_v1.set_chroma_location.chroma_location"])
check("invalid_enum_disabled_silent",
      CP.client_violations(en_res, S.names("-invalid_enum")) == [])
surf_snap = {"tree": {"nodes": [{"content_type": "bogus_99", "id": 1}]}}
check("enum_surfaced_detects_ipc_field",
      bool(CP.enum_surfaced(surf_snap, {"arg": "content_type", "value": 99})))
check("enum_surfaced_clean_snap_empty",
      CP.enum_surfaced({"tree": {"nodes": [{"content_type": "none", "id": 1}]}},
                       {"arg": "chroma_location", "value": 99}) == [])

print("\nFAILS:", FAIL)
sys.exit(1 if FAIL else 0)

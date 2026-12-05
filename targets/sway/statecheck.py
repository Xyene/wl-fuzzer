"""State checks: sway's tree and seats over IPC, for bugs that leave a
wrong state behind without crashing.

`snapshot(ipc)` reads GET_TREE, GET_WORKSPACES and GET_SEATS once;
`check(snap, phase)` returns the violated invariants as sorted
"kind:name(detail)" strings. The detail is kept low-cardinality (node
types and roles, never ids, names or geometry), since the engine buckets
by the whole string. `phase` is "post" once every client of the program
is gone, or "checkpoint" at the end of a program, with its windows still
mapped (wlfz-client --checkpoint).

Every check holds on a correct sway in any state a program can leave:
several seats, a session lock or a layer surface holding the keyboard,
outputs disabled or gone, hidden scratchpad containers. See CHECKS.
Not checked: a tiled container with a negative size. Tabs or stacks
nested in too little space give one, and sway clamps the view's size
(view_autoconfigure), so it is not a bug by itself.
"""

import json
import math

IPC_GET_WORKSPACES = 1
IPC_GET_TREE = 4
IPC_GET_SEATS = 101

# name -> (phases, what it means). "post": only once all clients are gone.
CHECKS = {
    "container_left": ("post", "a container is left after every client is gone"),
    "empty_hidden_workspace": ("post checkpoint",
                               "an empty, hidden workspace that no seat focuses is left "
                               "(not with several seats and outputs)"),
    "focused_count": ("post checkpoint", "more than one node says it is focused"),
    "focus_not_in_tree": ("post checkpoint", "a seat's focus is not a node in the tree"),
    "dup_id": ("post checkpoint", "a node is listed twice"),
    "focus_not_child": ("post checkpoint",
                        "a node's focus list (nodes whose parent is it) has a node "
                        "it doesn't list as a child"),
    "child_not_in_focus": ("post checkpoint",
                           "a child is missing from its parent's focus list (its "
                           "parent is another node, or it left the focus stack)"),
    "ws_output_mismatch": ("post checkpoint",
                           "a workspace's output is not the output listing it"),
    "empty_split": ("post checkpoint", "a split container without children"),
    "view_children": ("post checkpoint", "a view's container has children"),
    "split_layout_none": ("post checkpoint", "a split container with layout none"),
    "fullscreen_ws_multi": ("post checkpoint",
                            "two workspace-fullscreen containers on one workspace"),
    "fullscreen_global_multi": ("post checkpoint", "two global-fullscreen containers"),
    "scratch_fullscreen_multi": ("post checkpoint",
                                 "two workspace-fullscreen containers in one hidden "
                                 "scratchpad container"),
    "floating_size": ("post checkpoint", "a floating container with no area"),
    "focused_ws_hidden": ("post checkpoint",
                          "with one seat, the focused workspace is not visible"),
    "focus_in_scratchpad": ("post checkpoint",
                            "a seat focuses a hidden scratchpad container that is "
                            "not global fullscreen"),
    "ws_name_dup": ("post checkpoint", "two workspaces with one name"),
    "mark_dup": ("post checkpoint", "two containers with one mark"),
    "output_no_workspace": ("post checkpoint", "an enabled output without a workspace"),
    # ipc:invalid_json(DETAIL), from GET_TREE / GET_WORKSPACES / GET_SEATS
    # and from ipcsub.py's events and replies
    "invalid_json": ("post checkpoint",
                     "sway sent JSON that isn't valid (RFC 8259): NaN or Infinity "
                     "(detail: the field, e.g. a non-finite percent), or a syntax "
                     "error (detail: syntax)"),
    "invalid_utf8": ("post checkpoint",
                     "sway sent a string that isn't UTF-8 (a client's title or "
                     "app_id bytes, passed through)"),
    # (the main thing that brings out huge rects is a NaN width or height; that
    # node is then invalid_json(percent), not this)
    "rect_range": ("post checkpoint",
                   "a node's rect has a coordinate or size of 2^30 or more, or "
                   "INT_MIN in a floating container (a NaN or an overflowing "
                   "double converted to int)"),
    # percent is (width / parent width) * (height / parent height), of the
    # pending sizes (ipc_json_describe_container). Only for laid-out tiling:
    # not floating or fullscreen containers, not tiling behind a fullscreen
    # container (arrange_workspace skips it), on a powered-off output
    # (arrange_output skips it) or anywhere while a container is global
    # fullscreen (arrange_root lays out only that one, even from the
    # scratchpad), and not with a size <= 0 (too little space, see above)
    "percent_range": ("post checkpoint",
                      "a laid-out tiled container's percent is below 0 or above 1: "
                      "it is not inside its parent (detail: the parent's layout)"),
    "percent_sum": ("post checkpoint",
                    "the percents of a laid-out split's children add up to more "
                    "than 1: they overlap"),
    # seen by wlfz-client (its lock_leaks), not over IPC: lock:leak(EVENT)
    "lock_leak": ("client", "a client got input while another client's session "
                  "lock was in effect"),
    # seen by wlfz-client in programs with `xfercheck` (its xfer.faults):
    # xfer:FAULT
    "xfer_short": ("client", "a Wayland client read EOF before all of an X11 selection "
                   "owner's text, while that owner still owned the selection and "
                   "answered in full"),
    "xfer_noeof": ("client", "a Wayland client reading an X11 selection had no EOF a "
                   "second after the owner went away (its client closed, or its "
                   "window was destroyed)"),
    "xfer_fd_leak_recv": ("client", "once the program's clients were gone, the "
                          "compositor still had one of their receive pipes open"),
    "xfer_fd_leak_send": ("client", "once the program's clients were gone, the "
                          "compositor still had one of their sources' send pipes open"),
    "xfer_xwin_leak": ("client", "once the program's clients were gone, the X server "
                       "had more 10x10 transfer windows than when the program "
                       "started"),
}

DEFAULT = frozenset(CHECKS)

# percent rounding slack
PERCENT_EPS = 1e-6
# rect values at or past this are no real geometry (outputs are at most a
# few thousand pixels, and commands move or size by at most 99999)
RECT_MAX = 1 << 30
# what x86 gives for a NaN or out-of-range double converted to int
INT_MIN = -(1 << 31)


class _NonFinite(ValueError):
    pass


def _reject(const):
    raise _NonFinite(const)


def _nonfinite_keys(o, out, key="?"):
    # iterative: a deep tree must not hit the recursion limit
    stack = [(o, key)]
    while stack:
        o, key = stack.pop()
        if isinstance(o, float):
            if not math.isfinite(o):
                out.add(key)
        elif isinstance(o, dict):
            stack.extend((v, k) for k, v in o.items())
        elif isinstance(o, list):
            stack.extend((v, key) for v in o)


def loads(body, problems=None):
    """An IPC reply or event body (bytes or str) -> its JSON value, parsed
    strictly. Python's json takes NaN, Infinity and -Infinity, which aren't
    JSON (RFC 8259) and which IPC clients in other languages reject: those
    still parse (as floats), and the names of the fields holding them go
    into `problems` (a set). Bytes that aren't UTF-8 are decoded with
    U+FFFD, adding "utf8". Raises ValueError (after adding "syntax") if
    the body isn't JSON at all."""
    if isinstance(body, (bytes, bytearray)):
        try:
            body = bytes(body).decode("utf-8")
        except UnicodeDecodeError:
            if problems is not None:
                problems.add("utf8")
            body = bytes(body).decode("utf-8", "replace")
    try:
        try:
            return json.loads(body, parse_constant=_reject)
        except _NonFinite:
            v = json.loads(body)
    except ValueError:
        if problems is not None:
            problems.add("syntax")
        raise
    if problems is not None:
        _nonfinite_keys(v, problems)
    return v


def snapshot(ipc, timeout=3.0):
    """{"tree", "workspaces", "seats", "invalid_json"} from `ipc(msg_type,
    timeout=, problems=)` (problems: a set for `loads`), or None if sway
    didn't answer GET_TREE. "tree" is None if the reply wasn't JSON."""
    bad = set()
    tree = ipc(IPC_GET_TREE, timeout=timeout, problems=bad)
    if not isinstance(tree, dict):
        if not bad:
            return None
        tree = None
    wss = ipc(IPC_GET_WORKSPACES, timeout=timeout, problems=bad)
    seats = ipc(IPC_GET_SEATS, timeout=timeout, problems=bad)
    return {"tree": tree, "workspaces": wss if isinstance(wss, list) else None,
            "seats": seats if isinstance(seats, list) else None,
            "invalid_json": sorted(bad)}


def _finite(v):
    """`percent` is absent (null) or finite."""
    return not isinstance(v, float) or math.isfinite(v)


def _int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _children(n):
    return (n.get("nodes") or []) + (n.get("floating_nodes") or [])


def _walk(node, parent=None, ws=None, scratch=False, top=None, gfs=False):
    """(node, parent, workspace, in the scratchpad, its top-level
    container, it or an ancestor is global fullscreen)"""
    t = node.get("type")
    if t in ("con", "floating_con"):
        top = top or node
        gfs = gfs or node.get("fullscreen_mode") == 2
    yield node, parent, ws, scratch, top, gfs
    if t == "workspace":
        ws = node
        scratch = node.get("name") == "__i3_scratch"
    for c in _children(node):
        yield from _walk(c, node, ws, scratch, top, gfs)


def _is_view(n):
    # ipc-json adds the view's fields (shell, app_id, pid, ...) only to a
    # container that has a view
    return "shell" in n


def _role(n):
    return "view" if _is_view(n) else "split"


def _deco_count(n, p):
    """How many title bars ipc-json took off the rect's height: one, or
    every sibling's in a stacked parent (ipc_json_describe_node). A
    workspace child's siblings are its tiling or its floating list
    (container_get_siblings)."""
    if p is None or p.get("layout") != "stacked":
        return 1
    if p.get("type") == "workspace" and n.get("type") == "floating_con":
        return len(p.get("floating_nodes") or [])
    return len(p.get("nodes") or [])


def _size(n, p):
    """The container's own (pending) width and height."""
    r = n.get("rect") or {}
    d = (n.get("deco_rect") or {}).get("height", 0) or 0
    return r.get("width", 0), r.get("height", 0) + d * _deco_count(n, p)


def _ptype(p):
    if p is None:
        return "none"
    t = p.get("type")
    if t == "workspace" and p.get("name") == "__i3_scratch":
        return "scratch"
    return t


def _percent(n):
    v = n.get("percent")
    if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v):
        return v
    return None


def _check_percent(nodes, outputs, add):
    """percent_range and percent_sum, on workspaces (not the scratchpad)
    without a fullscreen container, on a powered output; the caller has
    made sure no container is global fullscreen."""
    stale = {ws.get("id") for n, _p, ws, _s, _t, _g in nodes
             if ws is not None and n.get("type") in ("con", "floating_con")
             and n.get("fullscreen_mode")}
    # arrange_output skips an output that is powered off (wlr_output
    # disabled), and what moves to its workspaces keeps its old size
    for o in outputs:
        if o.get("power") is False:
            stale |= {w.get("id") for w in o.get("nodes") or []}

    def laid_out(n, p):
        w, h = _size(n, p)
        return w > 0 and h > 0
    for n, p, ws, scratch, _top, _g in nodes:
        t = n.get("type")
        if t == "workspace":
            ws = n
        if scratch or ws is None or ws.get("name") == "__i3_scratch" or \
                ws.get("id") in stale or p is None:
            continue
        if t == "con" and not n.get("fullscreen_mode"):
            v = _percent(n)
            if v is not None and laid_out(n, p) and laid_out(p, None) and \
                    (v < -PERCENT_EPS or v > 1 + PERCENT_EPS):
                add("tree", "percent_range", p.get("layout"))
        # tiling children only: a workspace's floating ones are in
        # floating_nodes
        kids = n.get("nodes") or []
        # (a workspace says fullscreen_mode 1)
        if (t == "workspace" or t in ("con", "floating_con") and not n.get("fullscreen_mode")) \
                and n.get("layout") in ("splith", "splitv") and kids and laid_out(n, p):
            # (a child that is itself out of range is percent_range)
            vs = [_percent(k) for k in kids]
            if all(v is not None and -PERCENT_EPS <= v <= 1 + PERCENT_EPS for v in vs) and \
                    all(laid_out(k, n) for k in kids) and sum(vs) > 1 + PERCENT_EPS:
                add("tree", "percent_sum")


def check(snap, phase="post", enabled=DEFAULT):
    if snap is None:
        return ["tree:no_reply"]
    tree = snap["tree"]
    seats = snap.get("seats")
    wss = snap.get("workspaces")
    out = set()

    def add(kind, name, detail=None):
        if name in enabled and phase in CHECKS[name][0].split():
            out.add("%s:%s%s" % (kind, name, "(%s)" % detail if detail else ""))

    for d in snap.get("invalid_json") or ():
        if d == "utf8":
            add("ipc", "invalid_utf8")
        else:
            add("ipc", "invalid_json", d)
    if tree is None:
        return sorted(out)

    outputs = [o for o in tree.get("nodes") or [] if o.get("name") != "__i3"]
    nodes = list(_walk(tree))
    ids = {}
    focused = 0
    marks = {}
    for n, _p, _ws, _s, _t, _g in nodes:
        ids[n.get("id")] = ids.get(n.get("id"), 0) + 1
        if n.get("focused"):
            focused += 1
        for m in n.get("marks") or []:
            marks[m] = marks.get(m, 0) + 1
    if any(v > 1 for v in marks.values()):
        add("tree", "mark_dup")
    wsnames = [n.get("name") for n, _p, _w, _s, _t, _g in nodes
               if n.get("type") == "workspace"]
    if len(wsnames) != len(set(wsnames)):
        add("tree", "ws_name_dup")
    for o in outputs:
        if not o.get("nodes"):
            add("tree", "output_no_workspace")
    if any(v > 1 for v in ids.values()):
        add("tree", "dup_id")
    if focused > 1:
        add("tree", "focused_count")

    # node id -> inside a hidden scratchpad container, and not (inside) a
    # global-fullscreen one (root_scratchpad_show: shown as it is, without
    # a workspace)
    hidden = {}
    fs_ws = {}
    fs_scratch = {}
    fs_global = 0
    for n, p, ws, scratch, top, gfs in nodes:
        if scratch and top is not None:
            hidden[n.get("id")] = not gfs
        if _finite(n.get("percent")):
            # a floating container takes the size its client asks for
            # (with floating_maximum_size -1 x -1): only INT_MIN there
            floating = top is not None and top.get("type") == "floating_con"
            r = n.get("rect") or {}
            if any(_int(r.get(k)) and (r[k] == INT_MIN or not floating and abs(r[k]) >= RECT_MAX)
                   for k in ("x", "y", "width", "height")):
                add("tree", "rect_range", n.get("type"))
        t = n.get("type")
        # parent/child links: a node's focus list is seat0's focus-stack
        # entries whose parent is that node (ipc-json focus iterator). The
        # root's focus list holds outputs, and __i3 isn't a real output.
        if t in ("output", "workspace", "con", "floating_con") and \
                not scratch and n.get("name") not in ("__i3", "__i3_scratch"):
            kids = {c.get("id") for c in _children(n)}
            foc = set(n.get("focus") or [])
            if foc - kids:
                add("tree", "focus_not_child", t)
            if kids - foc:
                add("tree", "child_not_in_focus", t)
        if t == "workspace" and p is not None and p.get("type") == "output" and \
                p.get("name") != "__i3" and n.get("output") != p.get("name"):
            add("tree", "ws_output_mismatch")
        if t not in ("con", "floating_con"):
            continue
        if phase == "post":
            add("tree", "container_left", "%s,%s,%s" % (
                t, _role(n), "scratch" if scratch else "ws"))
        kids = _children(n)
        if _is_view(n):
            if kids:
                add("tree", "view_children")
        else:
            if not kids:
                add("tree", "empty_split", _ptype(p))
            if n.get("layout") == "none":
                add("tree", "split_layout_none")
        fm = n.get("fullscreen_mode") or 0
        if fm == 2:
            fs_global += 1
        elif fm == 1 and scratch:
            # one per hidden scratchpad container, even set by a client on
            # a container inside it (disable_hidden_fullscreen_workspace)
            fs_scratch[top.get("id")] = fs_scratch.get(top.get("id"), 0) + 1
        elif fm == 1 and ws is not None:
            fs_ws[ws.get("id")] = fs_ws.get(ws.get("id"), 0) + 1
        # rects are pending geometry less the title bars; hidden
        # scratchpad containers keep whatever they had. A tiled container
        # can be smaller than its title bars (deep tabs or stacks in a
        # small space): sway clamps the view's size (view_autoconfigure)
        w, h = _size(n, p)
        if t == "floating_con" and p is not None and p.get("type") == "workspace" \
                and not scratch and not fm and (w <= 0 or h <= 0):
            add("tree", "floating_size")
    if any(v > 1 for v in fs_ws.values()):
        add("tree", "fullscreen_ws_multi")
    if not fs_global:
        _check_percent(nodes, outputs, add)
    if fs_global > 1:
        add("tree", "fullscreen_global_multi")
    if any(v > 1 for v in fs_scratch.values()):
        add("tree", "scratch_fullscreen_multi")

    # seats: GET_SEATS focus is seat_get_focus, 0 while a lock or layer
    # surface has the keyboard (has_focus false)
    seat_focus = []
    # without GET_SEATS, any seat may hold a workspace
    unknown_hold = seats is None
    for s in seats or []:
        f = s.get("focus")
        if f:
            seat_focus.append(f)
            # with no output, the focus is a workspace on sway's fallback
            # output, which GET_TREE does not list
            if f not in ids and outputs:
                add("seat", "focus_not_in_tree")
            if hidden.get(f):
                add("seat", "focus_in_scratchpad")
            # a seat on a hidden scratchpad container (global fullscreen)
            # keeps its focus-inactive workspace, which we can't see
            if f in hidden and s.get("name") != "seat0":
                unknown_hold = True
        elif s.get("name") != "seat0":
            unknown_hold = True

    # an empty workspace is kept while it is a seat's focus-inactive node,
    # or its output's active workspace (workspace_consider_destroy).
    # seat0's focus-inactive node is the top of its focus stack: the root's
    # first focused output, that output's first focused workspace (even
    # when has_focus is false). Other seats are known only by their
    # GET_SEATS focus.
    held = set(seat_focus)
    rf = tree.get("focus") or []
    if rf:
        out0 = next((o for o in outputs if o.get("id") == rf[0]), None)
        if out0 is not None and out0.get("focus"):
            held.add(out0["focus"][0])
    # An output's active workspace, and GET_WORKSPACES "visible", are the
    # *current* seat's (output_get_active_workspace), and the current seat
    # is whichever seat ran the last command: a binding on another seat's
    # device leaves config->handler_context.seat on that seat. With one
    # output, a seat's active workspace there is that of its focus; with
    # more, a seat may keep an empty workspace as its active one on an
    # output it doesn't focus, which IPC doesn't show for other seats than
    # seat0 and may not show as "visible" even for seat0: skipped.
    if len(seats or []) > 1 and len(outputs) > 1:
        unknown_hold = True
    if isinstance(wss, list) and len(seats or []) == 1 and \
            any(w.get("focused") and not w.get("visible") for w in wss):
        add("tree", "focused_ws_hidden")
    if isinstance(wss, list) and not unknown_hold:
        empty = {n.get("id") for n, _p, _w, _s, _t, _g in nodes
                 if n.get("type") == "workspace" and n.get("name") != "__i3_scratch"
                 and not _children(n)}
        for w in wss:
            if w.get("id") in empty and not w.get("visible") and \
                    not w.get("focused") and w.get("id") not in held:
                add("tree", "empty_hidden_workspace")
    return sorted(out)


def names(spec):
    """--state-checks value -> frozenset of check names: a comma list of
    names, "default", "all" and "none"; "-NAME" removes a name (from the
    default set when it comes first). Raises ValueError on unknown names."""
    if spec in (None, ""):
        return DEFAULT
    out = None
    bad = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if part.startswith("-"):
            out = set(DEFAULT) if out is None else out
            if part[1:] not in CHECKS:
                bad.append(part[1:])
            out.discard(part[1:])
            continue
        out = set() if out is None else out
        if part == "default":
            out |= DEFAULT
        elif part == "all":
            out |= set(CHECKS)
        elif part == "none":
            out.clear()
        elif part in CHECKS:
            out.add(part)
        else:
            bad.append(part)
    if bad:
        raise ValueError("unknown state checks: %s" % ", ".join(sorted(bad)))
    return frozenset(out or ())

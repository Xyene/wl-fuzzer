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
import re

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
    "layout_tiling": ("post checkpoint",
                      "a laid-out splith/splitv container's children do not tile "
                      "its box cleanly (edges, constant non-negative gap, or cross-axis)"),
    "layout_bounds": ("post checkpoint",
                      "a laid-out tiled child's outer rect extends outside its parent"),
    "window_rect_bounds": ("post checkpoint",
                           "a laid-out view's window_rect extends outside its rect"),
    "for_window_size": ("checkpoint",
                        "a shown floating view matched by a for_window resize set "
                        "rule does not have the rule's target outer size (within 2 px), "
                        "with no later size-changing rule, command or client resize"),
    "ctl_resize_size": ("checkpoint",
                        "a shown floating view resized by a targeted ctl resize set "
                        "command does not have the expected outer size (within 2 px), "
                        "with no later size-changing command or client resize"),
    # seen by wlfz-client (its lock_leaks), not over IPC: lock:leak(EVENT)
    "lock_leak": ("client", "a client got input while another client's session "
                  "lock was in effect"),
    # keyboard-focus delivery check: synthetic KEY_F20 tap at checkpoint
    "focus_leak": ("client", "a client other than the owner of the tree-focused "
                   "view received a synthetic keyboard probe key"),
    # keyboard-focus state check: the client's "kbd" report at checkpoint,
    # kbd:focus_mismatch(DETAIL)
    "kbd_focus_mismatch": ("client", "sway's focused view (GET_SEATS) is not the client "
                           "surface holding the keyboard (its last wl_keyboard.enter "
                           "without a leave), or a client view holds it while sway "
                           "focuses another node"),
    # keymap delivery check: the client's "keymap" report (its checks after
    # each roundtrip), kbd:keymap_stale(FORMAT)
    "kbd_keymap_stale": ("client", "with a virtual keyboard as the only keyboard, a live "
                         "wl_keyboard of its seat last got a keymap of another format "
                         "than the virtual keyboard last uploaded (detail: the format "
                         "it did not get, no_keymap or xkb)"),
    # frame-callback liveness checks at checkpoint
    "frame_stuck": ("client", "a visible view with a damaged commit and frame callback "
                    "did not receive wl_callback.done within 350 ms"),
    "frame_hidden_done": ("client", "a hidden scratchpad view received wl_callback.done "
                          "for a frame callback committed while hidden"),
    # seen by wlfz-client in programs with `xfercheck` (its xfer.faults):
    # xfer:FAULT
    "xfer_short": ("client", "a Wayland client read EOF before all of an X11 selection "
                   "owner's text, while that owner still owned the selection and "
                   "answered in full"),
    "xfer_noeof": ("client", "a Wayland client reading an X11 selection had no EOF a "
                   "second after the owner's client closed while it owned the "
                   "selection"),
    "xfer_fd_leak_recv": ("client", "once the program's clients were gone, the "
                          "compositor still had one of their receive pipes open"),
    "xfer_fd_leak_send": ("client", "once the program's clients were gone, the "
                          "compositor still had one of their sources' send pipes open"),
    "xfer_xwin_leak": ("client", "once the program's clients were gone, the X server "
                       "had more 10x10 transfer windows than when the program "
                       "started"),
    # seen by wlfz-client (its enum_accepted): enum:IFACE.REQUEST.ARG
    "invalid_enum": ("client", "compositor accepted a request with an invalid enum "
                     "or bitfield argument without disconnecting the client"),
}

DEFAULT = frozenset(CHECKS)

# percent rounding slack
PERCENT_EPS = 1e-6
# rect values at or past this are no real geometry (outputs are at most a
# few thousand pixels, and commands move or size by at most 99999)
RECT_MAX = 1 << 30
# what x86 gives for a NaN or out-of-range double converted to int
INT_MIN = -(1 << 31)
# outer-size tolerance (px) for for_window resize set checks (rounding slack)
FOR_WINDOW_TOL = 2

_CRIT_TOK_RE = re.compile(
    r'([a-z_]+)(?:=(?:"((?:[^"\\]|\\.)*)"|\'((?:[^\'\\]|\\.)*)\'|([^\s\]]+)))?'
)
_AMT_RE = re.compile(r'^(-?\d+)(px|ppt)?$')
_FLOAT_LIMIT_RE = re.compile(
    r'^floating_(minimum|maximum)_size\s+(-?\d+)\s+x\s+(-?\d+)\s*$'
)
_FOR_WIN_RE = re.compile(r'^for_window\s+\[')
_HEX_ESC_RE = re.compile(r'\\(x[0-9a-fA-F]{2}|["\\nrt])')

_CTL_SIZE_VERBS = frozenset({
    "resize", "floating", "fullscreen", "border", "default_border",
    "default_floating_border", "titlebar_padding", "titlebar_border_thickness",
    "font", "floating_minimum_size", "floating_maximum_size", "swap",
    "reload", "synth",
})
_CTL_OUTPUT_SIZE_SUBS = frozenset({
    "mode", "resolution", "res", "scale", "transform", "disable", "enable",
    "toggle", "unplug",
})
_CTL_OUTPUT_BOX_SUBS = _CTL_OUTPUT_SIZE_SUBS | frozenset({"position", "pos"})


def _split_sway_cmds(cmd):
    """Split a sway command list on ',' and ';' outside double/single quotes."""
    parts, cur, quote = [], [], None
    esc = False
    for ch in cmd:
        if esc:
            cur.append(ch)
            esc = False
            continue
        if quote:
            cur.append(ch)
            if ch == "\\" and quote == '"':
                esc = True
            elif ch == quote:
                quote = None
            continue
        if ch in ('"', "'"):
            quote = ch
            cur.append(ch)
        elif ch in ",;":
            s = "".join(cur).strip()
            if s:
                parts.append(s)
            cur = []
        else:
            cur.append(ch)
    s = "".join(cur).strip()
    if s:
        parts.append(s)
    return parts


def _strip_brackets(s):
    """If `s` begins with `[criteria] ...`, return (inside, rest); else (None, s)."""
    if not s.startswith("["):
        return None, s
    quote, esc = None, False
    for i in range(1, len(s)):
        ch = s[i]
        if esc:
            esc = False
            continue
        if quote:
            if ch == "\\" and quote == '"':
                esc = True
            elif ch == quote:
                quote = None
            continue
        if ch in ('"', "'"):
            quote = ch
        elif ch == "]":
            return s[1:i], s[i + 1:].strip()
    return None, s


def _parse_criteria(text):
    """Criteria body inside [...] -> list of (key, value_or_None)."""
    out = []
    for m in _CRIT_TOK_RE.finditer(text):
        key = m.group(1)
        val = next((g for g in m.groups()[1:] if g is not None), None)
        out.append((key, val))
    return out


def parse_resize_set(cmd):
    """Parse `resize set ...` into (w_spec, h_spec), each None or (amount, unit)
    where unit is 'px' or 'ppt'; None if `cmd` is not a valid `resize set`."""
    toks = cmd.split()
    if len(toks) < 3 or toks[0] != "resize" or toks[1] != "set":
        return None
    i = 2

    def parse_amt(idx):
        if idx >= len(toks):
            return None, idx
        m = _AMT_RE.match(toks[idx])
        if not m:
            return None, idx
        amt = int(m.group(1))
        unit = m.group(2)
        idx += 1
        if unit is None:
            if idx < len(toks) and toks[idx] in ("px", "ppt"):
                unit = toks[idx]
                idx += 1
            else:
                unit = "px"
        return (amt, unit), idx

    w_spec = h_spec = None
    if i + 1 < len(toks) and toks[i] == "width" and toks[i + 1] != "height":
        i += 1
    if i < len(toks) and toks[i] != "height":
        w_spec, i = parse_amt(i)
        if w_spec is None:
            return None
    if i < len(toks):
        if i + 1 < len(toks) and toks[i] == "height":
            i += 1
        h_spec, i = parse_amt(i)
        if h_spec is None:
            return None
    if i != len(toks):
        return None
    if w_spec is not None and w_spec[0] <= 0:
        w_spec = None
    if h_spec is not None and h_spec[0] <= 0:
        h_spec = None
    return w_spec, h_spec


def parse_config(config_text):
    """Parse `for_window` rules and floating size constraints from a sway config."""
    rules = []
    fmin = (75, 50)
    fmax = (0, 0)
    has_title_size_rule = False
    for raw in (config_text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = _FLOAT_LIMIT_RE.match(line)
        if m:
            pair = (int(m.group(2)), int(m.group(3)))
            if m.group(1) == "minimum":
                fmin = pair
            else:
                fmax = pair
            continue
        if _FOR_WIN_RE.match(line):
            rest = line[len("for_window"):].strip()
            crit_text, cmd_text = _strip_brackets(rest)
            if crit_text is None or not cmd_text:
                continue
            crits = _parse_criteria(crit_text)
            cmds = _split_sway_cmds(cmd_text)
            if not crits or not cmds:
                continue
            rules.append((crits, cmds))
            if any(k == "title" for k, _ in crits) and any(
                    c.split()[0] in ("border", "resize", "floating", "fullscreen")
                    for c in cmds if c.split()):
                has_title_size_rule = True
    return {"rules": rules, "floating_min": fmin, "floating_max": fmax,
            "has_title_size_rule": has_title_size_rule}


def _re_match(pat, val):
    try:
        return bool(re.search(pat, val))
    except re.error:
        return False


def _match_criteria(crits, state, strict):
    for key, val in crits:
        if key == "app_id":
            if val is None or not state["app_id"] or not _re_match(val, state["app_id"]):
                return False
        elif key == "title":
            if val is None or not state["title"] or not _re_match(val, state["title"]):
                return False
        elif key == "shell":
            if val is None or not state["shell"] or not _re_match(val, state["shell"]):
                return False
        elif key == "floating":
            if not state["floating"]:
                return False
        elif key == "tiling":
            if state["floating"]:
                return False
        elif key == "con_mark":
            if val is None or not any(_re_match(val, m) for m in state["marks"]):
                return False
        elif key == "workspace":
            if val is None or not state["ws_name"] or not _re_match(val, state["ws_name"]):
                return False
        elif key == "all":
            continue
        else:
            if strict:
                return False
    return True


def _eval_rules(cfg, app_id, title, shell, ws_name, retrigger=False):
    """Simulate config `for_window` rules in order on a newly-mapped view ->
    (w_spec, h_spec, via_scratchpad). Models sway's `view->executed_criteria`
    dedup and `cmd_mark` calling `view_execute_criteria` recursively (so an
    earlier `[floating] border ...` rule re-triggers after `floating enable,
    resize set ..., mark ...`). Any matching (or potentially matching) rule
    that changes border/fullscreen/floating/size invalidates earlier resize
    targets."""
    state = {"app_id": app_id, "title": title, "shell": shell,
             "ws_name": ws_name, "floating": False, "marks": set()}
    res = {"w": None, "h": None, "via_sp": False, "in_sp": False}
    executed = set()
    rules = cfg.get("rules") or ()

    def run_criteria():
        for idx, (crits, cmds) in enumerate(rules):
            if idx in executed:
                continue
            pos = _match_criteria(crits, state, strict=True)
            may = pos or _match_criteria(crits, state, strict=False)
            if not may:
                continue
            if not pos:
                if any(c.split() and c.split()[0] in ("resize", "floating", "fullscreen",
                                                      "border", "swap")
                       for c in cmds):
                    res["w"] = res["h"] = None
                continue
            executed.add(idx)
            for cmd in cmds:
                toks = cmd.split()
                if not toks:
                    continue
                verb = toks[0]
                if verb == "floating" and len(toks) >= 2:
                    if toks[1] == "enable":
                        state["floating"] = True
                    elif toks[1] == "disable":
                        state["floating"] = False
                        res["w"] = res["h"] = None
                    elif toks[1] == "toggle":
                        state["floating"] = not state["floating"]
                        res["w"] = res["h"] = None
                elif verb == "resize":
                    if len(toks) >= 2 and toks[1] == "set":
                        if state["floating"]:
                            parsed = parse_resize_set(cmd)
                            if parsed is None:
                                res["w"] = res["h"] = None
                            else:
                                pw, ph = parsed
                                if pw is not None:
                                    res["w"] = None if (pw[1] == "ppt" and res["in_sp"]) else pw
                                if ph is not None:
                                    res["h"] = None if (ph[1] == "ppt" and res["in_sp"]) else ph
                                if pw is not None or ph is not None:
                                    res["via_sp"] = res["in_sp"]
                    else:
                        res["w"] = res["h"] = None
                elif verb in ("border", "fullscreen", "layout", "split", "splith",
                              "splitv", "splitt", "swap"):
                    if res["w"] is not None or res["h"] is not None:
                        res["w"] = res["h"] = None
                elif verb == "move" and "scratchpad" in toks[1:]:
                    res["in_sp"] = True
                    state["floating"] = True
                    if res["w"] is not None or res["h"] is not None:
                        res["via_sp"] = True
                elif verb == "mark" and len(toks) >= 2:
                    mark = toks[-1]
                    flags = set(toks[1:-1])
                    if "--toggle" in flags and mark in state["marks"]:
                        state["marks"].discard(mark)
                    elif "--add" in flags:
                        state["marks"].add(mark)
                    else:
                        state["marks"] = {mark}
                    # sway/commands/mark.c calls view_execute_criteria
                    run_criteria()
                elif verb == "unmark":
                    if len(toks) >= 2:
                        state["marks"].discard(toks[-1])
                    else:
                        state["marks"].clear()

    run_criteria()
    if retrigger:
        run_criteria()
    return res["w"], res["h"], res["via_sp"]


def _unescape_str(s):
    def rep(m):
        g = m.group(1)
        if g.startswith("x"):
            return chr(int(g[1:], 16))
        return {"\"": "\"", "\\": "\\", "n": "\n", "r": "\r", "t": "\t"}.get(g, g)
    return _HEX_ESC_RE.sub(rep, s)


def _split_wlfz_tokens(line):
    """Split one wlfz op line into tokens, preserving double-quoted strings."""
    toks, cur, quoted, esc = [], [], False, False
    for ch in line:
        if esc:
            cur.append(ch)
            esc = False
            continue
        if quoted:
            cur.append(ch)
            if ch == "\\":
                esc = True
            elif ch == '"':
                quoted = False
            continue
        if ch == '"':
            quoted = True
            cur.append(ch)
        elif ch in " \t":
            if cur:
                toks.append("".join(cur))
                cur = []
        else:
            cur.append(ch)
    if cur:
        toks.append("".join(cur))
    return toks


def _parse_wlfz_str(tok):
    """s:"..." or s:bare -> decoded str, or None."""
    if not tok.startswith("s:"):
        return None
    v = tok[2:]
    if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
        return _unescape_str(v[1:-1])
    if v.startswith("$"):
        return None
    return v


def _parse_wlfz_int(tok):
    if tok.startswith(("i:", "u:")):
        try:
            return int(tok[2:])
        except ValueError:
            return None
    return None


def _parse_wlfz_obj(tok):
    return tok[2:] if tok.startswith("o:") else None


def _parse_wlfz_new(tok):
    return tok[4:] if tok.startswith("new:") else None


def analyze_program(prog_text):
    """Inspect a .wlfz program for size-changing ctl commands, virtual input,
    layer-shell exclusive zones, and per-toplevel client-driven resizes / size
    hints / geometry changes."""
    global_skip = False
    ppt_skip = False
    layout_box_changed = False
    unknown_disqualified = False
    has_ctl_mark = False

    ifaces = {}          # obj -> interface name (from `bind`)
    surf_of_xs = {}      # xdg_surface -> wl_surface
    surf_of_tl = {}      # xdg_toplevel -> wl_surface
    surf_of_vp = {}      # wp_viewport -> wl_surface
    surf_of_dec = {}     # decoration -> wl_surface
    buf_size = {}        # wl_buffer -> (w, h)

    attached = {}        # surf -> pending buffer obj name
    mapped = set()       # surfs that have committed a non-null buffer
    map_buf = {}         # surf -> (buf_name, buf_size_or_None)
    app_ids = {}         # surf -> set of app_ids seen
    bad_surfs = set()
    title_changed_surfs = set()
    all_objs_of_surf = {}  # obj -> surf (for `raw`)
    ctl_resizes = {}       # ("app_id"|"con_mark", literal) -> (w_spec, h_spec)
    ctl_resize_bad = False

    def link(obj, surf):
        if obj and surf:
            all_objs_of_surf[obj] = surf

    for raw in (prog_text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        toks = _split_wlfz_tokens(line)
        if not toks:
            continue
        op = toks[0]
        if op == "ctl" and len(toks) >= 2:
            raw_cmd = line[3:].strip()
            if len(raw_cmd) >= 2 and raw_cmd[0] == '"' and raw_cmd[-1] == '"':
                raw_cmd = _unescape_str(raw_cmd[1:-1])
            for sub in _split_sway_cmds(raw_cmd):
                crit_text, body = _strip_brackets(sub)
                bt = body.split()
                if not bt:
                    continue
                v = bt[0]
                if v == "resize" and len(bt) >= 3 and bt[1] == "set":
                    global_skip = True
                    spec = parse_resize_set(body)
                    crits = _parse_criteria(crit_text) if crit_text else []
                    if (not ctl_resize_bad and spec and (spec[0] is not None or spec[1] is not None)
                            and len(crits) == 1 and crits[0][0] in ("app_id", "con_mark")
                            and crits[0][1] and re.fullmatch(r"[A-Za-z0-9_.-]+", crits[0][1])):
                        ck, cv = crits[0]
                        if ck == "con_mark" or any(cv in app_ids.get(s, ()) for s in mapped):
                            prev_w, prev_h = ctl_resizes.get((ck, cv), (None, None))
                            ctl_resizes[(ck, cv)] = (
                                spec[0] if spec[0] is not None else prev_w,
                                spec[1] if spec[1] is not None else prev_h,
                            )
                    else:
                        ctl_resizes.clear()
                elif v in _CTL_SIZE_VERBS:
                    global_skip = True
                    ctl_resizes.clear()
                elif v == "seat" and "cursor" in bt[1:]:
                    global_skip = True
                    ctl_resizes.clear()
                elif v == "move" and "mark" in bt[1:]:
                    global_skip = True
                    ctl_resizes.clear()
                elif v == "mark":
                    has_ctl_mark = True
                    ctl_resizes = {k: val for k, val in ctl_resizes.items() if k[0] != "con_mark"}
                elif v == "unmark":
                    ctl_resizes = {k: val for k, val in ctl_resizes.items() if k[0] != "con_mark"}
                elif v in ("create_output", "bar"):
                    ppt_skip = True
                    layout_box_changed = True
                    ctl_resizes.clear()
                elif v == "output" and len(bt) >= 3:
                    if bt[2] in _CTL_OUTPUT_SIZE_SUBS:
                        ppt_skip = True
                        ctl_resizes.clear()
                    if bt[2] in _CTL_OUTPUT_BOX_SUBS:
                        layout_box_changed = True
                        ctl_resizes.clear()
            continue

        if op == "bind" and len(toks) >= 4:
            obj, iface = toks[2], toks[3]
            ifaces[obj] = iface
            if "virtual_pointer" in iface or "virtual_keyboard" in iface:
                global_skip = True
                ctl_resize_bad = True
                ctl_resizes.clear()
            continue

        if op == "raw" and len(toks) >= 2:
            s = all_objs_of_surf.get(toks[1])
            if s:
                bad_surfs.add(s)
            continue

        if op != "req" or len(toks) < 2 or "." not in toks[1]:
            continue
        obj, method = toks[1].split(".", 1)
        args = toks[2:]

        if method == "create_surface" and args:
            s = _parse_wlfz_new(args[0])
            link(s, s)
        elif method == "get_xdg_surface" and len(args) >= 2:
            xs = _parse_wlfz_new(args[0])
            s = _parse_wlfz_obj(args[1])
            if xs and s:
                surf_of_xs[xs] = s
                link(xs, s)
        elif method == "get_toplevel" and args:
            tl = _parse_wlfz_new(args[0])
            s = surf_of_xs.get(obj)
            if tl and s:
                surf_of_tl[tl] = s
                link(tl, s)
        elif method == "get_viewport" and len(args) >= 2:
            vp = _parse_wlfz_new(args[0])
            s = _parse_wlfz_obj(args[1])
            if vp and s:
                surf_of_vp[vp] = s
                link(vp, s)
        elif method == "get_toplevel_decoration" and len(args) >= 2:
            dec = _parse_wlfz_new(args[0])
            tl = _parse_wlfz_obj(args[1])
            s = surf_of_tl.get(tl) if tl else None
            if dec and s:
                surf_of_dec[dec] = s
                link(dec, s)
        elif method == "create" and ifaces.get(obj) == "org_kde_kwin_server_decoration_manager" \
                and len(args) >= 2:
            dec = _parse_wlfz_new(args[0])
            s = _parse_wlfz_obj(args[1])
            if dec and s:
                surf_of_dec[dec] = s
                link(dec, s)
        elif method == "get_subsurface" and len(args) >= 3:
            parent = _parse_wlfz_obj(args[2])
            if parent:
                bad_surfs.add(parent)
        elif method in ("get_layer_surface", "set_exclusive_zone"):
            ppt_skip = True
        elif method == "create_buffer" and len(args) >= 4:
            b = _parse_wlfz_new(args[0])
            w, h = _parse_wlfz_int(args[2]), _parse_wlfz_int(args[3])
            if b and w is not None and h is not None:
                buf_size[b] = (w, h)
        elif method == "create_u32_rgba_buffer" and args:
            b = _parse_wlfz_new(args[0])
            if b:
                buf_size[b] = (1, 1)
        elif method == "create_immed" and len(args) >= 3:
            b = _parse_wlfz_new(args[0])
            w, h = _parse_wlfz_int(args[1]), _parse_wlfz_int(args[2])
            if b and w is not None and h is not None:
                buf_size[b] = (w, h)
        elif method == "set_app_id" and args:
            s = surf_of_tl.get(obj)
            if s:
                aid = _parse_wlfz_str(args[0])
                if aid is None:
                    bad_surfs.add(s)
                    unknown_disqualified = True
                else:
                    prev = app_ids.setdefault(s, set())
                    if s in mapped or (prev and aid not in prev):
                        bad_surfs.add(s)
                    prev.add(aid)
        elif method in ("set_title", "set_tag"):
            s = surf_of_tl.get(obj)
            if s and s in mapped:
                title_changed_surfs.add(s)
        elif method in ("set_min_size", "set_max_size", "resize"):
            s = surf_of_tl.get(obj)
            if s:
                bad_surfs.add(s)
        elif method in ("set_fullscreen", "set_maximized", "set_minimized"):
            s = surf_of_tl.get(obj)
            if s:
                bad_surfs.add(s)
            else:
                global_skip = True
        elif method == "set_window_geometry":
            s = surf_of_xs.get(obj)
            if s and s in mapped:
                bad_surfs.add(s)
        elif method == "attach" and args:
            b = _parse_wlfz_obj(args[0])
            dx = _parse_wlfz_int(args[1]) if len(args) >= 2 else 0
            dy = _parse_wlfz_int(args[2]) if len(args) >= 3 else 0
            if obj in mapped:
                mb_name, mb_sz = map_buf.get(obj, (None, None))
                cur_sz = buf_size.get(b) if b else None
                if b in (None, "null") or dx != 0 or dy != 0:
                    bad_surfs.add(obj)
                elif b != mb_name and (cur_sz is None or mb_sz is None or cur_sz != mb_sz):
                    bad_surfs.add(obj)
            attached[obj] = b
        elif method == "offset":
            if obj in mapped:
                dx = _parse_wlfz_int(args[0]) if len(args) >= 1 else 0
                dy = _parse_wlfz_int(args[1]) if len(args) >= 2 else 0
                if dx != 0 or dy != 0:
                    bad_surfs.add(obj)
        elif method in ("set_buffer_scale", "set_buffer_transform"):
            if obj in mapped:
                bad_surfs.add(obj)
        elif method in ("set_destination", "set_source"):
            s = surf_of_vp.get(obj)
            if s and s in mapped:
                bad_surfs.add(s)
        elif method in ("set_mode", "unset_mode", "request_mode"):
            s = surf_of_dec.get(obj)
            if s and s in mapped:
                bad_surfs.add(s)
        elif method == "commit":
            if obj not in mapped:
                b = attached.get(obj)
                if b and b != "null":
                    mapped.add(obj)
                    map_buf[obj] = (b, buf_size.get(b))

    disq = set()
    for s in bad_surfs:
        disq |= app_ids.get(s, set())
    tchg = set()
    for s in title_changed_surfs:
        tchg |= app_ids.get(s, set())
    return {
        "global_skip": global_skip or unknown_disqualified,
        "ppt_skip": ppt_skip,
        "layout_box_changed": layout_box_changed,
        "disqualified_app_ids": disq,
        "title_changed_app_ids": tchg,
        "has_ctl_mark": has_ctl_mark,
        "ctl_resizes": {} if (ctl_resize_bad or unknown_disqualified) else ctl_resizes,
    }


def for_window_context(config_text, program_text="", limits_dirty=False):
    """Build the `ctx` argument for `check()` from sway config and program text."""
    return {
        "config": parse_config(config_text),
        "program": analyze_program(program_text),
        "limits_dirty": bool(limits_dirty),
    }


def _layout_box(outputs):
    xs, ys, x2s, y2s = [], [], [], []
    for o in outputs:
        if o.get("power") is False:
            continue
        r = o.get("rect") or {}
        w, h = r.get("width", 0), r.get("height", 0)
        if w > 0 and h > 0:
            x, y = r.get("x", 0), r.get("y", 0)
            xs.append(x)
            ys.append(y)
            x2s.append(x + w)
            y2s.append(y + h)
    if not xs:
        return 0, 0
    return max(x2s) - min(xs), max(y2s) - min(ys)


def _floating_limits(cfg, outputs):
    """Compute (min_w, max_w, min_h, max_h) matching sway's
    floating_calculate_constraints."""
    bw, bh = _layout_box(outputs)
    cmin_w, cmin_h = cfg.get("floating_min", (75, 50))
    cmax_w, cmax_h = cfg.get("floating_max", (0, 0))
    min_w = 0 if cmin_w == -1 else (75 if cmin_w == 0 else cmin_w)
    min_h = 0 if cmin_h == -1 else (50 if cmin_h == 0 else cmin_h)
    max_w = math.inf if cmax_w == -1 else (bw if cmax_w == 0 else cmax_w)
    max_h = math.inf if cmax_h == -1 else (bh if cmax_h == 0 else cmax_h)
    return min_w, max_w, min_h, max_h


def _clamp(val, lo, hi):
    return max(lo, min(val, hi))


def _check_for_window_size(nodes, outputs, ctx, add):
    if not ctx or ctx.get("limits_dirty"):
        return
    cfg = ctx.get("config") or {}
    if not cfg.get("rules"):
        return
    prog = ctx.get("program") or {}
    if prog.get("global_skip"):
        return
    cmax = cfg.get("floating_max", (0, 0))
    if prog.get("layout_box_changed") and (cmax[0] == 0 or cmax[1] == 0):
        return

    off_ws = set()
    ws_sizes = set()
    for o in outputs:
        if o.get("power") is False:
            off_ws |= {w.get("id") for w in o.get("nodes") or []}
            continue
        for w in o.get("nodes") or []:
            r = w.get("rect") or {}
            rw, rh = r.get("width", 0), r.get("height", 0)
            if rw > 0 and rh > 0:
                ws_sizes.add((rw, rh))
        if not ws_sizes:
            r = o.get("rect") or {}
            rw, rh = r.get("width", 0), r.get("height", 0)
            if rw > 0 and rh > 0:
                ws_sizes.add((rw, rh))

    min_w, max_w, min_h, max_h = _floating_limits(cfg, outputs)
    disq = prog.get("disqualified_app_ids") or ()
    tchg = prog.get("title_changed_app_ids") or ()
    has_title_rule = cfg.get("has_title_size_rule", False)

    for n, p, ws, scratch, _top, _gfs in nodes:
        if scratch or p is None or p.get("type") != "workspace":
            continue
        if n.get("type") != "floating_con" or not _is_view(n):
            continue
        if n.get("shell") != "xdg_shell" or (n.get("fullscreen_mode") or 0):
            continue
        if ws is not None and ws.get("id") in off_ws:
            continue
        app_id = n.get("app_id") or ""
        if not app_id or app_id in disq:
            continue
        if has_title_rule and app_id in tchg:
            continue
        title = n.get("name") or ""
        ws_name = (ws.get("name") or "") if ws else ""
        retrigger = bool(prog.get("has_ctl_mark")) or (app_id in tchg)
        w_spec, h_spec, via_scratchpad = _eval_rules(
            cfg, app_id, title, n.get("shell") or "", ws_name, retrigger=retrigger)
        if w_spec is None and h_spec is None:
            continue
        uses_ppt = (w_spec is not None and w_spec[1] == "ppt") or \
            (h_spec is not None and h_spec[1] == "ppt")
        if uses_ppt and (prog.get("ppt_skip") or not ws_sizes):
            continue
        aw, ah = _size(n, p)
        cand_ws = ws_sizes if uses_ppt else {(0, 0)}
        matched = False
        for ws_w, ws_h in cand_ws:
            exp_w = None if w_spec is None else _clamp(
                (ws_w * w_spec[0] // 100) if w_spec[1] == "ppt" else w_spec[0],
                min_w, max_w)
            exp_h = None if h_spec is None else _clamp(
                (ws_h * h_spec[0] // 100) if h_spec[1] == "ppt" else h_spec[0],
                min_h, max_h)
            w_ok = exp_w is None or abs(aw - exp_w) <= FOR_WINDOW_TOL
            h_ok = exp_h is None or abs(ah - exp_h) <= FOR_WINDOW_TOL
            if w_ok and h_ok:
                matched = True
                break
        if not matched:
            detail = "scratchpad" if (via_scratchpad or
                                      n.get("scratchpad_state") not in (None, "none")) \
                else "direct"
            add("tree", "for_window_size", detail)


def _check_ctl_resize_size(nodes, outputs, ctx, add):
    """Expected-size ledger for runtime `ctl "[app_id|con_mark=...] resize set W H"`:
    verifies shown floating Wayland views match the targeted resize set outer size
    (clamped to floating limits, within FOR_WINDOW_TOL px) when no later size-changing
    op ran."""
    if not ctx or ctx.get("limits_dirty"):
        return
    cfg = ctx.get("config") or {}
    prog = ctx.get("program") or {}
    ledger = prog.get("ctl_resizes") or {}
    if not ledger:
        return
    cmax = cfg.get("floating_max", (0, 0))
    if prog.get("layout_box_changed") and (cmax[0] == 0 or cmax[1] == 0):
        return
    off_ws = set()
    ws_sizes = set()
    for o in outputs:
        if o.get("power") is False:
            off_ws |= {w.get("id") for w in o.get("nodes") or []}
            continue
        for w in o.get("nodes") or []:
            r = w.get("rect") or {}
            rw, rh = r.get("width", 0), r.get("height", 0)
            if rw > 0 and rh > 0:
                ws_sizes.add((rw, rh))
    min_w, max_w, min_h, max_h = _floating_limits(cfg, outputs)
    disq = prog.get("disqualified_app_ids") or ()

    for n, p, ws, scratch, _top, _gfs in nodes:
        if scratch or p is None or p.get("type") != "workspace":
            continue
        if n.get("type") != "floating_con" or not _is_view(n):
            continue
        if n.get("shell") != "xdg_shell" or (n.get("fullscreen_mode") or 0):
            continue
        if ws is not None and ws.get("id") in off_ws:
            continue
        app_id = n.get("app_id") or ""
        if app_id in disq:
            continue
        spec = ledger.get(("app_id", app_id)) if app_id else None
        if spec is None:
            for m in n.get("marks") or ():
                if ("con_mark", m) in ledger:
                    spec = ledger[("con_mark", m)]
                    break
        if spec is None:
            continue
        w_spec, h_spec = spec
        uses_ppt = (w_spec is not None and w_spec[1] == "ppt") or \
            (h_spec is not None and h_spec[1] == "ppt")
        if uses_ppt and (prog.get("ppt_skip") or not ws_sizes):
            continue
        aw, ah = _size(n, p)
        cand_ws = ws_sizes if uses_ppt else {(0, 0)}
        matched = False
        for ws_w, ws_h in cand_ws:
            exp_w = None if w_spec is None else _clamp(
                (ws_w * w_spec[0] // 100) if w_spec[1] == "ppt" else w_spec[0],
                min_w, max_w)
            exp_h = None if h_spec is None else _clamp(
                (ws_h * h_spec[0] // 100) if h_spec[1] == "ppt" else h_spec[0],
                min_h, max_h)
            w_ok = exp_w is None or abs(aw - exp_w) <= FOR_WINDOW_TOL
            h_ok = exp_h is None or abs(ah - exp_h) <= FOR_WINDOW_TOL
            if w_ok and h_ok:
                matched = True
                break
        if not matched:
            add("tree", "ctl_resize_size")


_FOCUS_SKIP_RE = re.compile(
    r"ext_session_lock|get_layer_surface|get_input_method|get_popup|"
    r"^[ \t]*x11[ \t]|seat[ \t]+seat1|synth[ \t]+(remove|unplug)[ \t]+kbd",
    re.M,
)


def _focused_view(snap):
    """If snap has a single seat whose focus is a non-scratchpad visible
    xdg_shell view with an app_id, return that view dict; else None."""
    if not snap or not snap.get("tree"):
        return None
    seats = snap.get("seats")
    if not isinstance(seats, list) or len(seats) != 1:
        return None
    fid = seats[0].get("focus")
    if not fid:
        return None
    for n, _p, _ws, scratch, _top, _gfs in _walk(snap["tree"]):
        if n.get("id") == fid:
            if scratch or n.get("shell") != "xdg_shell" or not n.get("visible", True):
                return None
            return n if n.get("app_id") else None
    return None


def can_focus_probe(snap, prog_text=""):
    """Whether a checkpoint synthetic key probe can unambiguously test
    keyboard-focus delivery on `snap`."""
    if _FOCUS_SKIP_RE.search(prog_text or ""):
        return False
    return _focused_view(snap) is not None


def _norm_app_id(aid):
    if aid and re.fullmatch(r"[A-Za-z0-9._-]{1,32}", aid):
        return aid
    return "other"


def check_focus_delivery(snap, results, prog_text="", enabled=DEFAULT):
    """Compare client focus-probe results against the checkpoint tree snapshot.
    Returns ['focus:leak(APP_ID)'] if a client not owning the focused view
    received KEY_F20."""
    if "focus_leak" not in enabled or not snap or not results:
        return []
    if _FOCUS_SKIP_RE.search(prog_text or ""):
        return []
    view = _focused_view(snap)
    if view is None:
        return []
    aid = view.get("app_id") or ""
    r = results[-1] if isinstance(results, list) else results
    if not isinstance(r, dict):
        return []
    foc = r.get("focus")
    if not isinstance(foc, dict) or foc.get("grab_proto"):
        return []
    hits = foc.get("probe_clients") or []
    if not hits:
        return []
    app_ids = foc.get("app_ids") or {}
    owners = {c for c, aids in app_ids.items() if aid in (aids or ())}
    if len(owners) != 1:
        return []
    leaked = [c for c in hits if c not in owners]
    if not leaked:
        return []
    return ["focus:leak(%s)" % _norm_app_id(aid)]


# the keyboard can go to a surface while sway's focus stays on a view: a
# session lock's surface (seat_set_focus, seat_send_focus), and an
# override-redirect X11 window (unmanaged_handle_map and
# unmanaged_handle_request_activate call seat_set_focus_surface without
# unfocus), made with `x11 create ... or` or `x11 attr W or=1`
_KBD_SKIP_RE = re.compile(r"ext_session_lock|^x11 create .*\bor\b|^x11 attr \S+ or=1", re.M)


def _kbd_key(app_id, title):
    """A view's (app_id, title), or None if it can't be compared: the
    client writes each byte >= 0x7f as its own \\u00XX, sway sends UTF-8."""
    for s in (app_id, title):
        if s is not None and (not isinstance(s, str) or any(ord(c) >= 0x7f for c in s)):
            return None
    return (app_id, title)


def check_kbd_focus(snap, results, prog_text="", enabled=DEFAULT, lock_left=False):
    """Compare sway's keyboard focus (GET_SEATS, GET_TREE) with the surface
    the client's keyboards hold (its "kbd" report, taken after a sync that
    follows the snapshot). Returns ['kbd:focus_mismatch(DETAIL)'] with
    DETAIL: no_enter (sway focuses a view of the client, which holds no
    surface), other_view (a view of the client holds the keyboard, sway
    focuses another view), held_ws / held_con (a view holds the keyboard,
    sway focuses a workspace or a split container). Views are matched by
    (app_id, title), only where that is unique on both sides."""
    if "kbd_focus_mismatch" not in enabled or not snap or not snap.get("tree") or not results:
        return []
    if lock_left or _KBD_SKIP_RE.search(prog_text or ""):
        return []
    r = results[-1] if isinstance(results, list) else results
    if not isinstance(r, dict):
        return []
    # (the client leaves out tainted connections: their keyboards and
    # toplevels may have changed by raw requests)
    kb = r.get("kbd")
    if not isinstance(kb, dict) or not kb.get("stable") or kb.get("grab") or kb.get("full"):
        return []
    clients = set(kb.get("clients") or ())
    if not clients:
        return []
    # seat0 only: the client's keyboards are seat0's (by wl_seat.name)
    seats = snap.get("seats")
    if not isinstance(seats, list):
        return []
    seat0 = [s for s in seats if isinstance(s, dict) and s.get("name") == "seat0"]
    if len(seat0) != 1 or (len(seats) > 1 and kb.get("unnamed")):
        return []
    fid = seat0[0].get("focus")
    if not fid:
        # a layer surface holds the keyboard (seat_set_focus_layer
        # unfocuses the node), or nothing does
        return []
    tree = snap["tree"]
    if not any(o.get("name") != "__i3" for o in tree.get("nodes") or []):
        return []
    pid = kb.get("pid")
    focus = None
    tree_keys = {}
    for n, _p, _ws, _s, _t, _g in _walk(tree):
        if n.get("id") == fid:
            focus = n
        if _is_view(n) and n.get("shell") == "xdg_shell" and n.get("pid") == pid:
            k = _kbd_key(n.get("app_id"), n.get("name"))
            tree_keys.setdefault(k, []).append(n)
    if focus is None or focus.get("type") not in ("con", "floating_con", "workspace"):
        return []
    if _is_view(focus) and (focus.get("shell") != "xdg_shell" or focus.get("pid") != pid):
        return []           # another client's view, or Xwayland's
    cl_keys = {}
    for t in kb.get("toplevels") or ():
        k = _kbd_key(t.get("app_id"), t.get("title"))
        cl_keys.setdefault(k, []).append(t.get("client"))

    def ident(key):
        """(the view, its client) if key names one view on both sides"""
        if key is None or len(tree_keys.get(key, ())) != 1 or len(cl_keys.get(key, ())) != 1:
            return None
        return tree_keys[key][0], cl_keys[key][0]

    held = {}
    for h in kb.get("held") or ():
        held.setdefault(h.get("client"), []).append(h)
    if any(h.get("role") != "toplevel" for hs in held.values() for h in hs):
        return []           # a layer or lock surface, or one we can't place
    out = set()
    if _is_view(focus):
        fv = ident(_kbd_key(focus.get("app_id"), focus.get("name")))
        if fv is not None and fv[1] in clients and not held.get(fv[1]):
            out.add("no_enter")
    for hs in held.values():
        for h in hs:
            hv = ident(_kbd_key(h.get("app_id"), h.get("title")))
            if hv is None or hv[0].get("id") == fid:
                continue
            out.add("other_view" if _is_view(focus) else
                    "held_ws" if focus.get("type") == "workspace" else "held_con")
    return ["kbd:focus_mismatch(%s)" % d for d in sorted(out)]


# commands that add, remove, move or reconfigure input devices: another
# keyboard can become the seat's keyboard (sway sets it on a keyboard's key
# or modifiers, and on configure when the seat has none), and one removed
# hands over only to a keyboard with a keymap (sway_keyboard_destroy)
_KEYMAP_SKIP_RE = re.compile(
    r"^[ \t]*ctl[ \t].*\b(synth[ \t]+(kbd2?|add|reset|remove|unplug)|seat|input|reload)\b",
    re.M)
# the name wlroots gives a virtual keyboard's input device
VK_DEVICE_NAME = "wlr_virtual_keyboard_v1"
_KEYMAP_DETAIL = {0: "no_keymap", 1: "xkb"}


def check_kbd_keymap(snap, results, prog_text="", enabled=DEFAULT):
    """The client's keymap report: after each roundtrip, with one virtual
    keyboard made in the program, it compared the format of the last
    wl_keyboard.keymap each live keyboard of that seat got with the format
    the virtual keyboard last uploaded (once syncs show the server
    handled the upload). That holds only while the virtual keyboard is the
    seat's keyboard, which here means it is the only one: the checkpoint's
    seats have no other keyboard device, and the program has no command
    that adds, removes or reconfigures one. Returns
    ['kbd:keymap_stale(FORMAT)'], FORMAT the format a keyboard did not get
    (no_keymap, xkb)."""
    if "kbd_keymap_stale" not in enabled or not snap or not results:
        return []
    r = results[-1] if isinstance(results, list) else results
    if not isinstance(r, dict):
        return []
    km = r.get("keymap")
    # (final: the client reached its checkpoint, so `snap` is this program's)
    if not isinstance(km, dict) or km.get("vks") != 1 or km.get("raw") or \
            not km.get("final") or not km.get("stale"):
        return []
    if _KEYMAP_SKIP_RE.search(prog_text or ""):
        return []
    seats = snap.get("seats")
    if not isinstance(seats, list):
        return []
    kbds = [d for s in seats if isinstance(s, dict) for d in (s.get("devices") or [])
            if isinstance(d, dict) and d.get("type") == "keyboard"]
    if len(kbds) > 1 or any(d.get("name") != VK_DEVICE_NAME for d in kbds):
        return []
    out = set()
    for e in km["stale"]:
        if isinstance(e, dict) and e.get("want") in _KEYMAP_DETAIL and \
                e.get("got") in _KEYMAP_DETAIL:
            out.add("kbd:keymap_stale(%s)" % _KEYMAP_DETAIL[e["want"]])
    return sorted(out)


_FRAME_SKIP_RE = re.compile(
    r"ext_session_lock|get_layer_surface|^[ \t]*(raw|rawreq)[ \t]|"
    r"set_minimized|opacity[ \t]+(set[ \t]+)?0(?![.\d])|"
    r"output[ \t]+\S+[ \t]+(disable|power[ \t]+off|dpms[ \t]+off)",
    re.M,
)


def can_frame_check(snap, prog_text=""):
    """Whether the program uses wl_surface.frame on a snapshot with xdg views."""
    if not snap or not snap.get("tree") or ".frame" not in (prog_text or ""):
        return False
    if _FRAME_SKIP_RE.search(prog_text or ""):
        return False
    return any(n.get("shell") == "xdg_shell"
               for n, _p, _ws, _scratch, _top, _gfs in _walk(snap["tree"]))


def _last_scratch_hide_op(prog_text):
    """Op index of the last `move ... scratchpad` if no `scratchpad show` or
    `fullscreen` ran after it; else None."""
    op_idx = 0
    hide_op = None
    for raw in (prog_text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("ctl "):
            low = line.lower()
            if "move" in low and "scratchpad" in low:
                hide_op = op_idx
            if "scratchpad show" in low or "fullscreen" in low:
                hide_op = None
        op_idx += 1
    return hide_op


def check_frame_liveness(snap, results, prog_text="", enabled=DEFAULT):
    """Check frame-callback liveness against checkpoint GET_TREE/GET_WORKSPACES:
    - frame:stuck if a uniquely-identified visible view with a damaged commit
      and frame callback did not get wl_callback.done
    - frame:hidden_done if a hidden scratchpad view got done for a frame
      callback committed after moving to scratchpad."""
    if not ({"frame_stuck", "frame_hidden_done"} & set(enabled)):
        return []
    if not snap or not snap.get("tree") or not results:
        return []
    if _FRAME_SKIP_RE.search(prog_text or ""):
        return []
    r = results[-1] if isinstance(results, list) else results
    if not isinstance(r, dict) or r.get("frame_bad_buf"):
        return []
    frames = r.get("frames") or []
    if not frames:
        return []
    tree = snap["tree"]
    wss = snap.get("workspaces") or []
    vis_ws = {w.get("id") for w in wss if isinstance(w, dict) and w.get("visible")}
    outputs = [o for o in tree.get("nodes") or [] if o.get("name") != "__i3"]
    off_ws = set()
    for o in outputs:
        if o.get("power") is False or o.get("active") is False:
            off_ws |= {w.get("id") for w in o.get("nodes") or []}
    nodes = list(_walk(tree))
    fs_global = any(gfs for _n, _p, _ws, _s, _t, gfs in nodes)
    fs_ws = {ws.get("id") for n, _p, ws, _s, _t, _g in nodes
             if ws is not None and n.get("type") in ("con", "floating_con")
             and n.get("fullscreen_mode") == 1}

    by_aid = {}
    for n, _p, ws, scratch, _top, gfs in nodes:
        if n.get("shell") != "xdg_shell":
            continue
        aid = n.get("app_id")
        if not aid:
            continue
        by_aid.setdefault(aid, []).append((n, ws, scratch, gfs))

    # only unambiguous app_ids (1 view in tree, 1 tracked frame entry)
    fr_by_aid = {}
    for fe in frames:
        if isinstance(fe, dict) and fe.get("app_id"):
            fr_by_aid.setdefault(fe["app_id"], []).append(fe)

    hide_op = _last_scratch_hide_op(prog_text)
    out = set()
    for aid, entries in fr_by_aid.items():
        if len(entries) != 1 or len(by_aid.get(aid) or ()) != 1:
            continue
        fe = entries[0]
        n, ws, scratch, gfs = by_aid[aid][0]
        rect = n.get("rect") or {}
        wrect = n.get("window_rect") or {}
        has_area = (rect.get("width", 0) > 0 and rect.get("height", 0) > 0
                    and wrect.get("width", 0) > 0 and wrect.get("height", 0) > 0)
        ws_id = ws.get("id") if ws else None
        vis_ok = (not scratch and n.get("visible") is True and has_area
                  and ws_id in vis_ws and ws_id not in off_ws
                  and (not fs_global or gfs)
                  and (ws_id not in fs_ws or (n.get("fullscreen_mode") or 0) > 0)
                  and (n.get("opacity", 1.0) or 0) > 0)
        if "frame_stuck" in enabled and vis_ok and not fe.get("done"):
            out.add("frame:stuck")
        if "frame_hidden_done" in enabled and scratch and not gfs and fe.get("done") \
                and hide_op is not None and (fe.get("commit_op") or -1) > hide_op \
                and (fe.get("since_ctl_ms") is None or fe.get("since_ctl_ms") >= 250):
            out.add("frame:hidden_done")
    return sorted(out)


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


def _outer_box(n, p):
    """(x, y, w, h) of a workspace or container's pending geometry (before
    ipc_json_describe_node shifts y and height by deco_rect.height * count)."""
    r = n.get("rect") or {}
    x, y, w, h = r.get("x", 0), r.get("y", 0), r.get("width", 0), r.get("height", 0)
    if n.get("type") in ("con", "floating_con"):
        d = (n.get("deco_rect") or {}).get("height", 0) or 0
        off = d * _deco_count(n, p)
        y -= off
        h += off
    return x, y, w, h


def _check_layout_geometry(nodes, outputs, add):
    """layout_tiling, layout_bounds and window_rect_bounds, using the same
    exclusions as _check_percent (no global fullscreen, non-scratchpad,
    no workspace fullscreen, powered output, laid-out positive sizes)."""
    stale = {ws.get("id") for n, _p, ws, _s, _t, _g in nodes
             if ws is not None and n.get("type") in ("con", "floating_con")
             and n.get("fullscreen_mode")}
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
        if t in ("con", "floating_con") and _is_view(n):
            _, _, rw, oh = _outer_box(n, p)
            wr = n.get("window_rect") or {}
            if rw > 0 and oh > 0 and wr:
                wx, wy = wr.get("x", 0), wr.get("y", 0)
                ww, wh = wr.get("width", 0), wr.get("height", 0)
                if wx < 0 or wy < 0 or ww < 0 or wh < 0 or \
                        (ww > 1 and wx + ww > rw) or (wh > 1 and wy + wh > oh):
                    add("tree", "window_rect_bounds", t)
        kids = n.get("nodes") or []
        if not kids:
            continue
        if not (t == "workspace" or (t in ("con", "floating_con") and not n.get("fullscreen_mode"))):
            continue
        if not laid_out(n, p):
            continue
        px, py, pw, ph = _outer_box(n, p)
        layout = n.get("layout")
        laid_kids = [k for k in kids if not k.get("fullscreen_mode") and laid_out(k, n)]
        for k in laid_kids:
            cx, cy, cw, ch = _outer_box(k, n)
            if cx < px or cy < py or cx + cw > px + pw or cy + ch > py + ph:
                add("tree", "layout_bounds", layout)
                break
        if layout not in ("splith", "splitv") or len(laid_kids) != len(kids):
            continue
        boxes = [_outer_box(k, n) for k in kids]
        if layout == "splith":
            if boxes[0][0] != px:
                add("tree", "layout_tiling", "splith_start")
            if boxes[-1][0] + boxes[-1][2] != px + pw:
                add("tree", "layout_tiling", "splith_end")
            gaps = [boxes[i + 1][0] - (boxes[i][0] + boxes[i][2]) for i in range(len(boxes) - 1)]
            if any(g < 0 for g in gaps):
                add("tree", "layout_tiling", "splith_overlap")
            elif gaps and max(gaps) != min(gaps):
                add("tree", "layout_tiling", "splith_gap")
            if any(by != py or bh != ph for _bx, by, _bw, bh in boxes):
                add("tree", "layout_tiling", "splith_cross")
        else:
            if boxes[0][1] != py:
                add("tree", "layout_tiling", "splitv_start")
            if boxes[-1][1] + boxes[-1][3] != py + ph:
                add("tree", "layout_tiling", "splitv_end")
            gaps = [boxes[i + 1][1] - (boxes[i][1] + boxes[i][3]) for i in range(len(boxes) - 1)]
            if any(g < 0 for g in gaps):
                add("tree", "layout_tiling", "splitv_overlap")
            elif gaps and max(gaps) != min(gaps):
                add("tree", "layout_tiling", "splitv_gap")
            if any(bx != px or bw != pw for bx, _by, bw, _bh in boxes):
                add("tree", "layout_tiling", "splitv_cross")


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


def check(snap, phase="post", enabled=DEFAULT, ctx=None):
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
        _check_layout_geometry(nodes, outputs, add)
    if phase == "checkpoint":
        fw_ctx = ctx if ctx is not None else snap.get("for_window_ctx")
        if "for_window_size" in enabled:
            _check_for_window_size(nodes, outputs, fw_ctx, add)
        if "ctl_resize_size" in enabled:
            _check_ctl_resize_size(nodes, outputs, fw_ctx, add)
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

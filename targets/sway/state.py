"""Tree-state features for `fuzz.py run --state-feedback`.

The client's sway transport appends one GET_TREE reply per checkpoint to
$WLFZ_STATE_OUT (see ctl.c): one before the first op, one after every
few sync points (`ctl` and `roundtrip` ops), and one at the end of the
program while its windows still exist. Each tree becomes a small set of
features; the engine keeps a program that reaches a feature no earlier
program reached.

A feature is a string. Geometry, names, titles, ids, marks' names and
which node is focused (except along the focus path) are dropped, sibling
order is ignored and counts are bucketed, so the number of features stays
small. The kinds:

  G:  outputs, workspaces, non-empty workspaces, scratchpad windows
      (each bucketed)
  D:  the depth of the deepest container below a workspace (bucketed),
      how many nodes say they are focused, and whether any node is
      urgent (u), marked (m) or global fullscreen (g)
  W:  one workspace: its layout, and its children two levels down
      (sorted, at most 2 distinct shapes per level, counts bucketed)
  S:  one scratchpad window or container, the same way
  F:  the path from the workspace to the focused node (each step: node
      kind, layout and flags, child count), whether the workspace is the
      hidden scratchpad, and the input the program holds down at that
      point (a pointer button, touch point, tablet tip, gesture or key
      pressed and not yet released by an earlier `synth`)

A node is V (a view; X for an Xwayland one) or C plus its layout (h v t
s); lower case when floating; then F1/F2 fullscreen (workspace/global),
S sticky, P owned by the scratchpad, and in F: only, U urgent and M
marked.

The program-start checkpoint is the state earlier programs on the same
instance left behind: its features are not credited to this program.

Seatops and the session lock are not in GET_TREE; the held-input part
of F is the closest a program can see of them. Input held by an earlier
program on the same instance is not seen.
"""
import hashlib
from targets.sway import statecheck

LAYOUT = {"splith": "h", "splitv": "v", "tabbed": "t", "stacked": "s"}
CHILD_SHAPES = 2   # distinct child shapes kept per level
SHAPE_DEPTH = 2    # levels below a workspace or scratchpad window
PATH_DEPTH = 6     # steps of the focus path


def _bucket(n, cap=3):
    return str(n) if n < cap else "%d+" % cap


def _is_view(n):
    return n.get("pid") is not None or n.get("app_id") is not None or \
        n.get("window") is not None


def _token(n, floating=False, path=False):
    """One node, without its children; `path`: also its U and M flags."""
    if _is_view(n):
        t = "X" if n.get("shell") == "xwayland" else "V"
    else:
        t = "C" + LAYOUT.get(n.get("layout"), "?")
    if floating:
        t = t.lower()
    fm = n.get("fullscreen_mode") or 0
    if fm:
        t += "F%d" % fm
    if n.get("sticky"):
        t += "S"
    if n.get("scratchpad_state") not in (None, "none"):
        t += "P"
    if path and n.get("urgent"):
        t += "U"
    if path and n.get("marks"):
        t += "M"
    return t


def _kids(n):
    return n.get("nodes") or [], n.get("floating_nodes") or []


def _group(nodes, depth, floating):
    shapes = sorted(set(_shape(c, depth, floating) for c in nodes))
    return ",".join(shapes[:CHILD_SHAPES]) + "#" + _bucket(len(nodes))


def _shape(n, depth, floating=False):
    t = _token(n, floating)
    tiling, flt = _kids(n)
    if not tiling and not flt:
        return t
    if depth <= 0:
        return t + "#" + _bucket(len(tiling) + len(flt))
    s = t
    if tiling:
        s += "(" + _group(tiling, depth - 1, False) + ")"
    if flt:
        s += "[" + _group(flt, depth - 1, True) + "]"
    return s


def _ws_token(ws, path=False):
    # (a workspace's fullscreen_mode is always 1, for i3 compatibility)
    t = "W" + LAYOUT.get(ws.get("layout"), "?")
    if path and ws.get("urgent"):
        t += "U"
    return t


def _ws_shape(ws):
    tiling, flt = _kids(ws)
    s = _ws_token(ws)
    if tiling:
        s += "(" + _group(tiling, SHAPE_DEPTH - 1, False) + ")"
    if flt:
        s += "[" + _group(flt, SHAPE_DEPTH - 1, True) + "]"
    return s


def _depth(n):
    """Levels of containers below n (0: no children)."""
    tiling, flt = _kids(n)
    return 1 + max(_depth(c) for c in tiling + flt) if tiling or flt else 0


def _has_focus(n):
    tiling, flt = _kids(n)
    return bool(n.get("focused")) or any(_has_focus(c) for c in tiling + flt)


def _focus_path(ws, scratch):
    """Steps from workspace `ws` to its focused descendant (cut to
    PATH_DEPTH steps and "+"), or None."""
    def walk(n, floating, depth):
        tiling, flt = _kids(n)
        step = (_ws_token(n, True) if n.get("type") == "workspace"
                else _token(n, floating, True)) + "#" + _bucket(len(tiling) + len(flt))
        if n.get("focused"):
            return [step]
        if depth >= PATH_DEPTH:
            return [step, "+"] if _has_focus(n) else None
        for c in tiling:
            r = walk(c, False, depth + 1)
            if r:
                return [step] + r
        for c in flt:
            r = walk(c, True, depth + 1)
            if r:
                return [step] + r
        return None
    p = walk(ws, False, 0)
    if p and scratch:
        p[0] = "scratch"
    return p


def tree_features(tree, held=""):
    feats = set()
    outputs, scratch_ws = [], []
    for o in tree.get("nodes") or []:
        if o.get("name") == "__i3":
            scratch_ws += [w for w in o.get("nodes") or [] if w.get("name") == "__i3_scratch"]
        else:
            outputs.append(o)
    wss = [w for o in outputs for w in o.get("nodes") or [] if w.get("type") == "workspace"]
    focused, flags = 0, set()
    stack = [tree]
    while stack:
        n = stack.pop()
        focused += bool(n.get("focused"))
        if n.get("type") in ("con", "floating_con"):
            if n.get("urgent"):
                flags.add("u")
            if n.get("marks"):
                flags.add("m")
            if n.get("fullscreen_mode") == 2:
                flags.add("g")
        stack += (n.get("nodes") or []) + (n.get("floating_nodes") or [])
    scratch = [c for w in scratch_ws for c in (w.get("floating_nodes") or [])]
    depth = max([_depth(w) for w in wss + scratch_ws] or [0])
    feats.add("G:o%s w%s n%s s%s" % (
        _bucket(len(outputs)), _bucket(len(wss), 4),
        _bucket(sum(1 for w in wss if any(_kids(w))), 4), _bucket(len(scratch))))
    feats.add("D:d%s f%d %s" % (_bucket(depth, 5), min(focused, 2),
                                "".join(sorted(flags))))
    for w in wss:
        feats.add("W:" + _ws_shape(w))
    for c in scratch:
        feats.add("S:" + _shape(c, SHAPE_DEPTH - 1, True))
    path = None
    for w in wss:
        path = path or _focus_path(w, False)
    for w in scratch_ws:
        path = path or _focus_path(w, True)
    if path is None:
        # focus outside every workspace: on an output or the root, or on
        # sway's fallback workspace when there are no outputs
        f = next((n for n in [tree] + outputs if n.get("focused")), None)
        path = [f.get("type", "?") if f else "none"]
    feats.add("F:" + "/".join(path) + ("|" + held if held else ""))
    return feats


def signature(feats):
    """One checkpoint's whole state: a hash of its sorted features."""
    return hashlib.blake2b("\n".join(sorted(feats)).encode(),
                           digest_size=8).hexdigest()


# --- input a program holds down, from its `synth` ops ---------------------

def _held_after(cmds):
    """Kinds of input pressed and not released after `cmds` (synth
    commands, in order): p pointer button, t touch point, d tablet tip,
    g gesture, k key."""
    held = {"p": set(), "t": set(), "d": set(), "g": set(), "k": set()}
    # sway runs "a; b" and "a, b" as separate commands
    cmds = [c for cmd in cmds for c in cmd.replace(",", ";").split(";")]
    for cmd in cmds:
        w = cmd.split()
        if len(w) < 2 or w[0] != "synth":
            continue
        dev, verb, arg = w[1], (w[2] if len(w) > 2 else ""), w[3:]
        if dev == "reset" or (dev in ("remove", "unplug") and verb == "all"):
            for v in held.values():
                v.clear()
            continue
        if dev in ("remove", "unplug"):     # that device's state is gone
            for k in "ptgk":
                held[k] = {e for e in held[k] if (e[0] if k != "g" else e) != verb}
            if verb == "tablet":
                held["d"].clear()
            continue
        if dev.startswith("ptr"):
            if verb == "press" and arg:
                held["p"].add((dev, arg[0]))
            elif verb == "release" and arg:
                held["p"].discard((dev, arg[0]))
            elif verb in ("swipe", "pinch", "hold") and arg:
                if arg[0] == "begin":
                    held["g"].add(dev)
                elif arg[0] == "end":
                    held["g"].discard(dev)
        elif dev.startswith("touch"):
            if verb == "down" and arg:
                held["t"].add((dev, arg[0]))
            elif verb in ("up", "cancel") and arg:
                if arg[0] == "all":
                    held["t"] = {k for k in held["t"] if k[0] != dev}
                else:
                    held["t"].discard((dev, arg[0]))
        elif dev == "tablet" and arg:
            v = arg[0]
            if v == "down":
                held["d"].add(verb)
            elif v in ("up", "out"):
                held["d"].discard(verb)
        elif dev.startswith("kbd"):
            if verb == "press":
                held["k"].update((dev, k) for k in arg)
            elif verb == "release":
                held["k"].difference_update((dev, k) for k in arg)
    return "".join(k for k in "ptdgk" if held[k])


def _ctl_ops(prog):
    """(op index, command) of the `synth` ctl ops of a wlfz.Program."""
    from wlfz import unquote
    out = []
    for i, l in enumerate(l for l in prog.lines if l.is_op):
        if l.kind == "ctl" and l.fields and "synth" in l.fields[0]:
            try:
                out.append((i, unquote(l.fields[0])))
            except Exception:
                pass
    return out


def state_features(path, prog=None):
    """(features, signatures) of the checkpoints in `path` (lines
    "OP<TAB>JSON" or "OP<TAB>=" for the same tree as the line before;
    OP -1 for the program-start one) of a run of `prog` (a
    wlfz.Program, or None), without those of the program-start state."""
    feats, sigs, base, base_sigs = set(), set(), set(), set()
    try:
        # titles and app_ids are the clients' bytes, not always UTF-8
        f = open(path, encoding="utf-8", errors="replace")
    except OSError:
        return feats, sigs
    ctl = _ctl_ops(prog) if getattr(prog, "lines", None) else []
    tree = None
    with f:
        for line in f:
            op, _, js = line.partition("\t")
            try:
                op = int(op)
                if js.strip() != "=":    # "=": the previous tree again
                    tree = None
                    # NaN etc. are statecheck's to report, not a reason
                    # to drop the tree
                    tree = statecheck.loads(js)
            except ValueError:
                continue
            if not isinstance(tree, dict):
                continue
            held = _held_after([c for i, c in ctl if i <= op]) if ctl and op >= 0 else ""
            fs = tree_features(tree, held)
            if op < 0:
                base |= fs
                base_sigs.add(signature(fs))
            else:
                feats |= fs
                sigs.add(signature(fs))
    return feats - base, sigs - base_sigs

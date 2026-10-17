"""sway commands for engine/txngen.py (slow configure acks): `cmds(rng,
kind, synth)` -> commands, every one allowed by ctl_allowlist.txt.

kind
  open   resizes mapped tiled views, so sway sends them a configure and its
         transaction waits for their acks (`should_configure`: the content
         size changes); the gaps toggles and `layout toggle split` resize
         every tiled view on the workspace, so they come up most
  tree   changes the tree while that transaction waits: moves, scratchpad,
         workspace switches, splits that get reaped when their child moves
         out (`splitv` / `layout tabbed` / `splitv` and a closing sibling is
         swaywm/sway#9443), floating and fullscreen, and with synth input
         clicks, taps and drags that hit-test the tree as it is
  focus  a focus change: sway sends the views it (de)activates a
         configure outside the transaction
  drag   (press, release): a pointer button or touch point held across
         the rest of the snippet, as a user dragging a title or border
         while the layout changes under it
"""

OPEN = [
    "gaps inner current toggle 12", "gaps outer current toggle 8",
    "gaps inner current toggle 12", "gaps outer current toggle 8",
    "layout toggle split", "layout toggle split", "layout tabbed", "layout stacking",
    "resize grow width 50 px", "resize shrink width 40 px", "border toggle",
    "fullscreen toggle", "floating toggle",
]

TREE = [
    ["move left"], ["move right"], ["move up"], ["move down"],
    ["move scratchpad"], ["scratchpad show"], ["move scratchpad", "scratchpad show"],
    ["move container to workspace 2"], ["move container to workspace back_and_forth"],
    ["workspace 2"], ["workspace back_and_forth"], ["workspace 2", "workspace 1"],
    ["split v", "move left"], ["split h", "move up"], ["split v", "move scratchpad"],
    ["splitv", "layout tabbed", "splitv"], ["focus parent", "move right"],
    ["focus parent", "layout tabbed"], ["focus parent", "move scratchpad"],
    ["floating toggle"], ["fullscreen toggle"], ["fullscreen enable global"],
    ["layout toggle split"], ["layout tabbed"], ["focus left"], ["focus right"],
    ["sticky toggle"], ["kill"], ["border toggle"],
]

FOCUS = ["focus left", "focus right", "focus up", "focus down", "focus next",
         "focus prev"]

REGIONS = ["title", "content", "center", "border:left", "border:right",
           "border:top", "border:bottom", "corner:br", "corner:tl"]


def _pos(rng):
    tgt = rng.choice(["focused", "view:0", "view:1", "view:2", "con:1", "tab:0", "tab:1"])
    return "@%s:%s" % (tgt, rng.choice(REGIONS))


def _synth_tree(rng):
    p, q = _pos(rng), _pos(rng)
    return [rng.choice([
        "synth ptr click BTN_LEFT %s" % p,
        "synth ptr move %s" % p,
        "synth ptr drag BTN_LEFT %s %s" % (p, q),
        "synth ptr drag BTN_LEFT %s by %d %d" % (p, rng.choice([-120, -40, 0, 60, 200]),
                                                 rng.choice([-80, 0, 50, 300])),
        "synth touch tap %s" % p,
        "synth touch drag %s %s" % (p, q),
        "synth tablet pen tap %s" % p,
    ])]


def _drag(rng):
    p, q = _pos(rng), _pos(rng)
    if rng.random() < 0.6:
        btn = rng.choice(["BTN_LEFT", "BTN_LEFT", "BTN_RIGHT"])
        return (["synth ptr move %s" % p, "synth ptr press %s" % btn],
                ["synth ptr move %s" % q, "synth ptr release %s" % btn])
    tid = rng.choice(["0", "1"])
    return (["synth touch down %s %s" % (tid, p)],
            ["synth touch motion %s %s" % (tid, q), "synth touch up %s" % tid])


from targets.sway import ctlgen


def cmds(rng, kind, synth=False):
    if kind == "open":
        if rng.random() < 0.2:
            return [ctlgen.gen_output_reconfig(rng)]
        return [rng.choice(OPEN)]
    if kind == "tree":
        r = rng.random()
        if r < 0.25:
            return [ctlgen.gen_output_reconfig(rng)]
        if synth and r < 0.55:
            return _synth_tree(rng)
        return list(rng.choice(TREE))
    if kind == "focus":
        return [rng.choice(FOCUS)]
    if kind == "drag":
        return _drag(rng) if synth else None
    return None

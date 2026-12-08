"""sway commands for engine/protogen.py (multi-step protocol flows):
`cmd(action, *args)` -> a `synth` command (every one allowed by
ctl_allowlist.txt), for builds with synth-input.patch.

action           args                    command
add              DEV                     synth add DEV
touch_down       POS                     synth touch down 0 POS
touch_motion     POS                     synth touch motion 0 POS
touch_up                                 synth touch up 0
touch_cancel                             synth touch cancel 0
ptr_move         POS                     synth ptr move POS
ptr_press                                synth ptr press BTN_LEFT
ptr_release                              synth ptr release BTN_LEFT
ptr_rel          DX DY                   synth ptr rel DX DY
tool_in          TOOL POS                synth tablet TOOL in POS
tool_move        TOOL POS                synth tablet TOOL move POS
tool_down        TOOL                    synth tablet TOOL down
tool_up          TOOL                    synth tablet TOOL up
tool_out         TOOL                    synth tablet TOOL out
remove           DEV                     synth remove DEV
ptr2_click       POS                     synth ptr2 click BTN_LEFT POS
seat_attach      SEAT DEV                seat SEAT attach 0:0:wlfz_synth_DEV
                                         (DEV kbd_0, ptr_1, ...)

POS is ("focused", REGION), ("view", N, REGION) or ("output", N), as
@focused:REGION, @view:N:REGION and @output:N:center.
"""


def _pos(p):
    if p[0] == "focused":
        return "@focused:%s" % p[1]
    if p[0] == "view":
        return "@view:%d:%s" % (p[1], p[2])
    return "@output:%d:center" % p[1]


def cmd(action, *a):
    if action == "add":
        return "synth add %s" % a[0]
    if action == "remove":
        return "synth remove %s" % a[0]
    if action == "touch_down":
        return "synth touch down 0 %s" % _pos(a[0])
    if action == "touch_motion":
        return "synth touch motion 0 %s" % _pos(a[0])
    if action == "touch_up":
        return "synth touch up 0"
    if action == "touch_cancel":
        return "synth touch cancel 0"
    if action == "ptr_move":
        return "synth ptr move %s" % _pos(a[0])
    if action == "ptr_press":
        return "synth ptr press BTN_LEFT"
    if action == "ptr_release":
        return "synth ptr release BTN_LEFT"
    if action == "ptr_rel":
        return "synth ptr rel %d %d" % (a[0], a[1])
    if action == "tool_in":
        return "synth tablet %s in %s" % (a[0], _pos(a[1]))
    if action == "tool_move":
        return "synth tablet %s move %s" % (a[0], _pos(a[1]))
    if action in ("tool_down", "tool_up", "tool_out"):
        return "synth tablet %s %s" % (a[0], action[5:])
    if action == "ptr2_click":
        return "synth ptr2 click BTN_LEFT %s" % _pos(a[0])
    if action == "seat_attach":
        return "seat %s attach 0:0:wlfz_synth_%s" % (a[0], a[1])
    if action == "create_output":
        return "create_output"
    if action == "output_unplug":
        return "output %s unplug" % a[0]
    if action == "output_mode":
        return "output %s mode %s" % (a[0], a[1])
    if action == "output_scale":
        return "output %s scale %s" % (a[0], a[1])
    if action == "output_transform":
        return "output %s transform %s" % (a[0], a[1])
    if action == "unplug":
        return "synth unplug %s" % a[0]
    if action == "swipe_begin":
        return "synth ptr swipe begin %d" % a[0]
    if action == "swipe_update":
        return "synth ptr swipe update %d %d" % (a[0], a[1])
    if action == "swipe_end":
        return "synth ptr swipe end%s" % (" cancel" if a and a[0] else "")
    if action == "pinch_begin":
        return "synth ptr pinch begin %d" % a[0]
    if action == "pinch_update":
        return "synth ptr pinch update %d %d %s %s" % (a[0], a[1], a[2], a[3])
    if action == "pinch_end":
        return "synth ptr pinch end%s" % (" cancel" if a and a[0] else "")
    if action == "hold_begin":
        return "synth ptr hold begin %d" % a[0]
    if action == "hold_end":
        return "synth ptr hold end%s" % (" cancel" if a and a[0] else "")
    if action == "kbd_tap":
        return "synth kbd tap %s" % a[0]
    raise ValueError("unknown proto input action %r" % action)

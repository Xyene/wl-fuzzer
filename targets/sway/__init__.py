"""sway target: see README.md."""
import os

from targets.sway.instance import SwayInstance as Instance, RULES  # noqa: F401
from targets.sway import ctlgen

HERE = os.path.dirname(os.path.abspath(__file__))
CTL_POLICY = os.path.join(HERE, "ctl_allowlist.txt")
# environment the ctl transport reads (named in C reproducers' run line)
CTL_ENV = "SWAYSOCK"
INSTANCE_ARGS = "build=asan|planted|plain (or root=PREFIX)"


def ctl_gen(rng):
    return ctlgen.gen(rng)


def ctl_samples():
    return [
        "workspace 1", "workspace 2", "workspace number 3",
        "focus left", "focus right", "focus up", "focus down",
        "layout tabbed", "layout stacking", "layout toggle split",
        "split h", "split v", "split toggle",
        "fullscreen enable", "fullscreen disable", "fullscreen toggle",
        "floating enable", "floating disable", "floating toggle",
        "border none", "border pixel 2", "border normal",
        "move left", "move right", "move up", "move down",
        "move to workspace 2", "move window to workspace 3",
        "resize set width 400 px", "resize grow width 50 px",
        "kill", "sticky enable", "sticky disable",
        "mark m1", "unmark", "focus mode_toggle",
        "create_output", "scratchpad show", "move scratchpad",
        "gaps inner all set 5", "title_format %title",
        "nop test", "workspace prev", "workspace next",
    ]

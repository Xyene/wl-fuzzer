"""labwc target: see README.md. Protocol-only: labwc has no IPC to carry
ctl commands, so every `ctl` op is skipped (ctl.c)."""
from targets.labwc.instance import LabwcInstance as Instance, RULES  # noqa: F401

INSTANCE_ARGS = "build=asan|plain[-NAME] (or root=PREFIX)"

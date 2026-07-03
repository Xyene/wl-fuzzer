"""Null target: no out-of-band control and no compositor launcher.

The client built with TARGET=none runs programs against whatever
compositor $WAYLAND_DISPLAY names; ctl ops are skipped. To fuzz a
compositor with the engine, give it a target with an Instance, or use
harness.instance.CommandInstance (fuzz.py --target none --compositor CMD).
"""

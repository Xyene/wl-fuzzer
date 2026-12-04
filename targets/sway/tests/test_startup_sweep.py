#!/usr/bin/env python3
"""startup_sweep.py without a compositor: the condition table, socket
discovery, and that its buckets load as the engine's (--known)."""
import os
import socket
import sys
import tempfile
import threading
import types

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import startup_sweep as ss  # noqa: E402
from fuzz import load_known  # noqa: E402

KEYS = {"desc", "cfg", "cfg_pre", "cfg_only", "files", "chmod", "env", "args", "config",
        "default_config", "runtime", "display", "xwl", "xwl_bin", "ipc", "x11", "action",
        "sub", "validate", "reach", "reps"}
ACTIONS = {"sigterm", "sigint", "ipc_exit", "wait_exit", "parent_exit"}


def test_conditions():
    assert len(ss.C) > 80
    for name, c in ss.C.items():
        assert set(c) <= KEYS, (name, set(c) - KEYS)
        assert c.get("desc"), name
        if "action" in c:
            assert c["action"][0] in ACTIONS, name
        if c.get("xwl_bin") not in (None, "missing"):
            assert c["xwl_bin"] in ss.XWL_SCRIPTS, name
        assert c.get("runtime") in (None, "unset", "missing", "ro", "file", "shared",
                                    "root_ro", "open", "long"), name
        assert c.get("display") in (None, "taken", "locked", "stale", "nested"), name
        assert c.get("config") in (None, "missing", "dir", "unreadable", "none"), name


def test_socks():
    with tempfile.TemporaryDirectory() as d:
        ss_ = []
        for n in ("wayland-1", "wayland-2", "sway-ipc.1000.11.sock", "sway-ipc.1000.22.sock"):
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.bind(os.path.join(d, n))
            ss_.append(s)
        wls, sock = ss._sway_socks(d, None, 22)
        assert wls == [os.path.join(d, "wayland-1"), os.path.join(d, "wayland-2")]
        assert sock == os.path.join(d, "sway-ipc.1000.22.sock")
        # $SWAYSOCK wins only if it is a socket (sway falls back otherwise)
        open(os.path.join(d, "file.sock"), "w").close()
        assert ss._sway_socks(d, os.path.join(d, "file.sock"), 22)[1] == sock
        assert ss._sway_socks(d, os.path.join(d, "sway-ipc.1000.11.sock"), 22)[1] == \
            os.path.join(d, "sway-ipc.1000.11.sock")
        for s in ss_:
            s.close()


def test_buckets_known():
    with tempfile.TemporaryDirectory() as out:
        run_dir = os.path.join(out, "inst")
        os.mkdir(run_dir)
        open(os.path.join(run_dir, "sway.log"), "w").close()
        args = types.SimpleNamespace(out=out, label="asan-input", build="asan-input", root="")
        lock = threading.Lock()
        crash = {"kind": "assert", "stack_sig": "wlr_backend_finish|multi_backend_destroy",
                 "summary": "Assertion failed", "exit_code": None, "signal": 6,
                 "report": "r", "log_tail": "t"}
        hang = {"kind": "hang", "stack_sig": "xwm_create|xwayland_mark_ready",
                "summary": "no IPC reply", "hang": {"frames": []}, "report": "", "log_tail": ""}
        for name, st in (("rt_missing", crash), ("rt_ro", crash), ("xwl_hang_ready", hang)):
            run = types.SimpleNamespace(status=st, name=name, dir=run_dir)
            ss.write_bucket(args, run, True, lock)
        keys, _, info = load_known([os.path.join(out, "crashes"), os.path.join(out, "hangs")])
        assert info["confirmed"] == 2 and not info["name_mismatch"], info
        assert ss.sig_hash_of(crash["stack_sig"]) in keys
        assert ss.hang_key(hang["stack_sig"]) in keys
        import json
        r = json.load(open(os.path.join(out, "crashes", ss.sig_hash_of(crash["stack_sig"]),
                                        "repro.json")))
        assert r["conditions"] == ["rt_missing", "rt_ro"] and r["condition"] == "rt_missing"
        assert "fake_xwayland" not in r
        h = json.load(open(os.path.join(out, "hangs", ss.hang_key(hang["stack_sig"]),
                                        "repro.json")))
        assert h["fake_xwayland"] is True and h["condition"] == "xwl_hang_ready"


if __name__ == "__main__":
    for n, f in sorted(globals().items()):
        if n.startswith("test_") and callable(f):
            f()
            print("ok", n)

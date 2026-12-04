#!/usr/bin/env python3
"""Start sway once per startup/teardown condition and bucket what breaks.

  startup_sweep.py --root PREFIX|--build B --out DIR [--jobs N] [--only A,B]
  startup_sweep.py --list

Fuzzing campaigns always start sway in a good environment, so the paths
that run when the environment or the config is wrong, or when sway is
told to exit while it is still starting, are never exercised. This sweep
starts one fresh sway per condition (CONDITIONS below): XDG_RUNTIME_DIR
unset, missing, read-only, not the user's or too long; the Wayland
display taken, all displays locked, a stale socket, sway nested in
another sway; SWAYSOCK in a missing or read-only directory; missing XKB
data and bad XKB settings; a missing, unreadable or broken config, include
cycles, bad `output` lines, unknown commands, failing `exec`s; `-C`; exit
by SIGTERM, SIGINT, IPC `exit` and `exec swaymsg exit` at several delays
after the start; and with Xwayland, `xwayland force|enable` with the
Xwayland binary missing, failing, hung or crashing.

Each run waits for sway to come up (Wayland socket and IPC answering) or
to exit, does the condition's action, then has sway exit (SIGTERM unless
the action already asked it to) and waits for it. A run's findings are
the sway process's own ASan report or assert, a non-fatal UBSan site, a
signal sway did not get from the sweep, and a hang (no exit within
--exit-timeout, or alive but not up within --start-timeout), with the
stack sampled by gdb. A clean non-zero exit is not a finding: sway is
expected to refuse to start under many of these conditions. Reports of
child processes (swaymsg, swaynag, swaybar) are counted in results.jsonl
but not bucketed as sway's.

Findings are confirmed by one re-run and written in the engine's format:
DIR/crashes/<sig_hash_of>/ and DIR/hangs/<hang_key>/ (repro.json,
report.txt, sway.log, run.sh), DIR/ubsan/<key>/ (site.json, report.txt),
so `engine/fuzz.py --known DIR/crashes` and the usual triage apply.
repro.json has no programs: `condition` names the condition and
`conditions` lists every one that hit the bucket; run.sh re-runs one.
DIR/results.jsonl has one line per run, with `reached`: whether the sway
log shows the condition took effect (a vacuous run says false).
"""
import argparse
import concurrent.futures as cf
import fcntl
import glob
import hashlib
import json
import os
import re
import select
import shlex
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "engine"))
from harness import classify  # noqa: E402
from harness.instance import asan_options, ubsan_options, wl_sync  # noqa: E402
from targets.sway import instance as sway_instance  # noqa: E402
from targets.sway import xwl  # noqa: E402
from targets.sway.instance import SwayInstance, ipc_request, IPC_GET_VERSION  # noqa: E402
from fuzz import sig_hash_of, hang_key  # noqa: E402

IPC_RUN_COMMAND = 0
IPCSUB = os.path.join(HERE, "ipcsub.py")

# --------------------------------------------------------------------------
# conditions
#
# Keys (all optional):
#   desc      one line
#   cfg       config text appended to the instance config; cfg_pre: put
#             before it (an error on the first line); cfg_only: replaces it
#   files     {name: text} written to the instance dir first; "{dir}" in
#             any text, env value or arg is the instance dir
#   env       {VAR: value or None (unset)}
#   args      extra sway arguments; config: "missing" | "dir" |
#             "unreadable" | "none" (no -c: sway searches its default paths)
#   runtime   XDG_RUNTIME_DIR: "unset" | "missing" | "ro" | "file" |
#             "shared" (/tmp: root's, mode 1777) | "open" (0755) |
#             "long" (fits wayland-N but not sway-ipc.*.sock)
#   display   "taken" (wayland-1 is another listener's) | "locked" (all of
#             wayland-0..32 are locked) | "stale" (a dead wayland-1 socket)
#             | "nested" (WAYLAND_DISPLAY is another sway's, wayland backend)
#   xwl       "force" | "enable"; xwl_bin: "missing" | "false" | "hang" |
#             "crash" | "die_later" (instead of the working wrapper)
#   ipc       IPC commands sent once sway is up (e.g. `synth` a keyboard)
#   x11       connect to sway's X display once up (lazy Xwayland start)
#   action    (what, delay s after spawn): "sigterm" | "sigint" |
#             "ipc_exit" | "parent_exit" (nested: stop the outer sway)
#   sub       run the IPC subscriber (a status bar) once up
#   validate  -C: sway exits after checking the config, never comes up
#   reach     regex the sway log (or the run) must show, else vacuous
# --------------------------------------------------------------------------

BAD_OUTPUT = """output HEADLESS-1 mode
output HEADLESS-1 scale big
output HEADLESS-1 position 10
output HEADLESS-1 transform 45
output HEADLESS-1 frobnicate
output HEADLESS-1 resolution 1920x1080@60Hz junk
"""
KBD = ["synth add kbd", "synth kbd tap KEY_A"]

C = {}


def cond(name, **kw):
    assert name not in C, name
    C[name] = kw


# XDG_RUNTIME_DIR
cond("rt_unset", runtime="unset", reach=r"XDG_RUNTIME_DIR is not set",
     desc="XDG_RUNTIME_DIR unset: sway refuses to start")
cond("rt_missing", runtime="missing", reach=r"(?i)unable to open wayland socket|socket",
     desc="XDG_RUNTIME_DIR names a missing directory")
cond("rt_ro", runtime="ro", reach=r"(?i)unable to open wayland socket|socket",
     desc="XDG_RUNTIME_DIR is read-only (0500)")
cond("rt_file", runtime="file", reach=r"(?i)unable to open wayland socket|socket",
     desc="XDG_RUNTIME_DIR is a regular file")
cond("rt_shared", runtime="shared", reach="@up",
     desc="XDG_RUNTIME_DIR=/tmp, owned by root, mode 1777")
cond("rt_root_ro", runtime="root_ro", reach=r"(?i)unable to open wayland socket|socket",
     desc="XDG_RUNTIME_DIR is a root-owned directory the user can't write")
cond("rt_open", runtime="open", reach="@up",
     desc="XDG_RUNTIME_DIR mode 0755")
cond("rt_long", runtime="long", reach=r"(?i)ipc|socket path",
     desc="XDG_RUNTIME_DIR long enough for wayland-N but not the IPC socket")
cond("rt_long_validate", runtime="long", validate=True, reach="@exit",
     desc="as rt_long, with -C")

# Wayland display
cond("wl_taken", display="taken", reach="@up",
     desc="wayland-1 is another compositor's (socket and lock held)")
cond("wl_locked", display="locked", reach=r"(?i)unable to open wayland socket|socket",
     desc="wayland-0..32 all locked by other compositors")
cond("wl_stale", display="stale", reach="@up",
     desc="a stale wayland-1 socket and unheld lock from a crashed session")
cond("wl_nested", display="nested", reach="@up",
     desc="WAYLAND_DISPLAY is a running sway: sway starts nested (wayland backend)")
cond("wl_nested_parent_exit", display="nested", action=("parent_exit", 0.0), reach="@up",
     desc="nested sway, then the outer sway exits")
cond("wl_nested_sigterm_early", display="nested", action=("sigterm", 0.1),
     desc="nested sway, SIGTERM 0.1 s after the start")

# SWAYSOCK
cond("sock_missing_dir", env={"SWAYSOCK": "{dir}/nope/sway.sock"}, reach=r"(?i)ipc|socket",
     desc="SWAYSOCK in a missing directory")
cond("sock_ro_dir", env={"SWAYSOCK": "{dir}/rosock/sway.sock"}, files={"rosock/": None},
     reach=r"(?i)ipc|socket", desc="SWAYSOCK in a read-only directory")
cond("sock_exists", env={"SWAYSOCK": "{dir}/stale.sock"}, files={"stale.sock": ""},
     reach="@up", desc="SWAYSOCK names an existing file (stale from another session)")
cond("sock_set_validate", env={"SWAYSOCK": "{dir}/nope/sway.sock"}, validate=True,
     reach="@exit", desc="SWAYSOCK in a missing directory, with -C")

# XKB (a keyboard is plugged in once sway is up: headless has none)
# xkbcommon falls back to /usr/share/X11/xkb when XKB_CONFIG_ROOT is missing,
# but not when it exists without data or is empty: that is "no XKB data"
cond("xkb_root_missing", env={"XKB_CONFIG_ROOT": "{dir}/nope"}, ipc=KBD,
     reach="@up", desc="XKB_CONFIG_ROOT names a missing directory (falls back)")
cond("xkb_root_empty", env={"XKB_CONFIG_ROOT": "{dir}/xkbempty"}, files={"xkbempty/": 0o755},
     ipc=KBD, reach=r"(?i)keymap", desc="no XKB data: XKB_CONFIG_ROOT is an empty directory")
cond("xkb_root_emptystr", env={"XKB_CONFIG_ROOT": ""}, ipc=KBD,
     reach=r"(?i)keymap", desc="no XKB data: XKB_CONFIG_ROOT is set but empty")
cond("xkb_root_empty_validate", env={"XKB_CONFIG_ROOT": "{dir}/xkbempty"},
     files={"xkbempty/": 0o755}, validate=True, reach=r"(?i)keymap",
     desc="no XKB data, with -C")
cond("xkb_layout_bad", env={"XKB_DEFAULT_LAYOUT": "zz"}, ipc=KBD,
     reach=r"(?i)keymap|xkb", desc="XKB_DEFAULT_LAYOUT=zz (no such layout)")
cond("xkb_variant_bad", env={"XKB_DEFAULT_LAYOUT": "us", "XKB_DEFAULT_VARIANT": "nonexistent"},
     ipc=KBD, reach=r"(?i)keymap|xkb", desc="a variant the layout doesn't have")
cond("xkb_rules_bad", env={"XKB_DEFAULT_RULES": "nonexistent"}, ipc=KBD,
     reach=r"(?i)keymap|xkb|rules", desc="XKB_DEFAULT_RULES names missing rules")
cond("xkb_options_bad", env={"XKB_DEFAULT_OPTIONS": "ctrl:nonexistent"}, ipc=KBD,
     reach=r"(?i)keymap|xkb", desc="an unknown XKB option")
cond("xkb_cfg_layout_bad", cfg="input type:keyboard xkb_layout zz\n", ipc=KBD,
     reach=r"(?i)keymap|xkb", desc="`input type:keyboard xkb_layout zz`")
cond("xkb_cfg_file_missing", cfg="input type:keyboard xkb_file {dir}/nope.xkb\n", ipc=KBD,
     reach=r"(?i)xkb_file|keymap|xkb", desc="`xkb_file` names a missing file")
cond("xkb_cfg_file_bad", cfg="input type:keyboard xkb_file {dir}/bad.xkb\n",
     files={"bad.xkb": "xkb_keymap {\n  xkb_keycodes { include \"nope\" };\n"},
     ipc=KBD, reach=r"(?i)keymap|xkb", desc="`xkb_file` with a broken keymap")
cond("xkb_cfg_layout_no_data", cfg="input type:keyboard xkb_layout de\n",
     env={"XKB_CONFIG_ROOT": "{dir}/xkbempty"}, files={"xkbempty/": 0o755}, ipc=KBD,
     reach=r"(?i)keymap", desc="a configured layout and no XKB data")

# config file
cond("cfg_missing", config="missing", reach=r"(?i)config", desc="-c names a missing file")
cond("cfg_dir", config="dir", reach=r"(?i)config", desc="-c names a directory")
cond("cfg_unreadable", config="unreadable", reach=r"(?i)config",
     desc="-c names a file the user can't read")
cond("cfg_empty", cfg_only="", reach="@up",
     desc="an empty config (defaults: lazy Xwayland, swaybg missing)")
cond("cfg_default", config="none", default_config=True, reach="@up",
     desc="no -c: sway's default config copied to ~/.config/sway/config")
cond("cfg_none", config="none", reach=r"Cannot find config file",
     desc="no -c and no config file anywhere")
cond("include_missing_first", cfg_pre="include {dir}/nope.conf\n", reach="@up",
     desc="`include` of a missing file, first line")
cond("include_missing_last", cfg="include {dir}/nope.conf\n", reach="@up",
     desc="`include` of a missing file, last line")
cond("include_glob_empty", cfg="include {dir}/conf.d/*\n", files={"conf.d/": 0o755},
     reach="@up", desc="`include` of a glob that matches nothing")
cond("include_dir", cfg="include {dir}/conf.d\n", files={"conf.d/": 0o755},
     reach="@up", desc="`include` of a directory")
cond("include_self", cfg="include {dir}/config\n", reach="@up",
     desc="the config includes itself")
cond("include_cycle", cfg="include {dir}/a.conf\n",
     files={"a.conf": "include {dir}/b.conf\nworkspace_layout tabbed\n",
            "b.conf": "include {dir}/a.conf\ndefault_border pixel 2\n"},
     reach="@up", desc="a.conf includes b.conf includes a.conf")
cond("include_unreadable", cfg="include {dir}/secret.conf\n", files={"secret.conf": ""},
     chmod={"secret.conf": 0o000}, reach="@up", desc="`include` of an unreadable file")
cond("output_bad_first", cfg_pre=BAD_OUTPUT, reach=r"(?i)error|invalid|unknown",
     desc="bad `output` lines before the rest")
cond("output_bad_last", cfg=BAD_OUTPUT, reach=r"(?i)error|invalid|unknown",
     desc="bad `output` lines after the rest")
cond("output_bad_include", cfg="include {dir}/out.conf\n", files={"out.conf": BAD_OUTPUT},
     reach=r"(?i)error|invalid|unknown", desc="bad `output` lines in an included file")
cond("output_all_disabled", cfg="output * disable\n", reach="@up",
     desc="every output disabled from the config")
cond("output_power_off", cfg="output * power off\n", reach="@up",
     desc="every output powered off from the config")
cond("output_missing_bg", cfg="swaybg_command {dir}/no-swaybg\noutput * bg {dir}/nope.png fill\n",
     reach="@up", desc="a background with swaybg missing and a missing image")
cond("unknown_cmd_V", cfg="frobnicate 1\nfocus_follows_mouse maybe\n", args=["-V"],
     reach=r"(?i)unknown|invalid|error", desc="unknown commands and bad values, with -V")
cond("unknown_in_mode", cfg='mode "resize" {\n  frobnicate\n  bindsym Escape mode default\n}\n',
     reach=r"(?i)unknown|invalid|error", desc="an unknown command inside a mode block")
cond("unclosed_block", cfg='mode "resize" {\n  bindsym Escape mode default\n',
     reach="@up", desc="a block that is never closed")
cond("stray_brace", cfg_pre="}\n", reach="@up", desc="a stray `}` on the first line")
cond("bad_bindsym", cfg="bindsym Mod4+NotAKey nop\nbindsym nop\n",
     reach=r"(?i)unknown|invalid|error", desc="bindsym with an unknown key and no key")
cond("exec_missing", cfg="exec /nonexistent/prog --flag\nexec_always /nonexistent/other\n",
     reach="@up", desc="`exec` and `exec_always` of missing programs")
cond("exec_fails", cfg="exec_always false\nexec sh -c 'exit 3'\nexec\n",
     reach="@up", desc="`exec`s that fail at once, and an empty `exec`")
cond("exec_swaymsg_exit", cfg="exec swaymsg exit\n", action=("wait_exit", 0),
     desc="`exec swaymsg exit`: exit while sway is starting")
cond("exec_swaymsg_reload", cfg="exec swaymsg reload\nexec_always swaymsg reload\n",
     reach="@up", desc="`reload` from an `exec` while sway is starting")
cond("cfg_exit", cfg="exit\n", action=("wait_exit", 0), desc="`exit` in the config")

# --validate
cond("validate_ok", validate=True, reach="@exit", desc="-C with a good config")
cond("validate_bad", validate=True, cfg="frobnicate\n" + BAD_OUTPUT, reach="@exit",
     desc="-C with errors")
cond("validate_missing", validate=True, config="missing", reach="@exit",
     desc="-C with a missing config")
cond("validate_cycle", validate=True, cfg="include {dir}/a.conf\n",
     files={"a.conf": "include {dir}/b.conf\n", "b.conf": "include {dir}/a.conf\n"},
     reach="@exit", desc="-C with an include cycle")
cond("validate_exec", validate=True, cfg="exec /nonexistent\nexec_always true\n",
     reach="@exit", desc="-C with `exec`s (not run)")

# exit races: SIGTERM, SIGINT, IPC exit at delays after the spawn
DELAYS = (0.0, 0.02, 0.1, 0.3, 0.6, 1.0, 2.0)
for _d in DELAYS:
    _t = ("%g" % _d).replace(".", "p")
    cond("sigterm_%s" % _t, action=("sigterm", _d), desc="SIGTERM %g s after the start" % _d)
    cond("sigint_%s" % _t, action=("sigint", _d), desc="SIGINT %g s after the start" % _d)
    cond("ipcexit_%s" % _t, action=("ipc_exit", _d),
         desc="IPC `exit` as soon as IPC answers, %g s after the start" % _d)
cond("ipcexit_sub", action=("ipc_exit", 0.0), sub=True,
     desc="IPC `exit` with a status bar subscribed")
cond("sigterm_sub", action=("sigterm", 1.0), sub=True,
     desc="SIGTERM with a status bar subscribed")
cond("sigterm_cfg_errors", cfg="frobnicate\n" + BAD_OUTPUT, action=("sigterm", 0.6),
     desc="SIGTERM while swaynag shows config errors")

# Xwayland
for _d in (0.1, 0.5, 1.0, 2.0):
    _t = ("%g" % _d).replace(".", "p")
    cond("xwl_sigterm_%s" % _t, xwl="force", action=("sigterm", _d),
         desc="xwayland force, SIGTERM %g s after the start" % _d)
    cond("xwl_ipcexit_%s" % _t, xwl="force", action=("ipc_exit", _d),
         desc="xwayland force, IPC `exit` %g s after the start" % _d)
cond("xwl_ok", xwl="force", reach=r"(?i)xwayland",
     desc="xwayland force, working Xwayland (baseline)")
cond("xwl_missing", xwl="force", xwl_bin="missing", reach=r"(?i)xwayland", reps=5,
     desc="xwayland force, Xwayland binary missing")
cond("xwl_false", xwl="force", xwl_bin="false", reach=r"(?i)xwayland", reps=5,
     desc="xwayland force, Xwayland exits with 1 at once")
cond("xwl_hang", xwl="force", xwl_bin="hang", reach=r"(?i)xwayland",
     desc="xwayland force, Xwayland never becomes ready")
cond("xwl_crash", xwl="force", xwl_bin="crash", reach=r"(?i)xwayland", reps=5,
     desc="xwayland force, Xwayland dies of SIGSEGV at start")
cond("xwl_ready_crash", xwl="force", xwl_bin="ready_crash", reach=r"(?i)xwayland", reps=3,
     desc="xwayland force, Xwayland reports its display, then dies")
cond("xwl_hang_partial", xwl="force", xwl_bin="hang_partial", reach=r"(?i)xwayland",
     desc="xwayland force, Xwayland hangs after half its display number")
cond("xwl_hang_ready", xwl="force", xwl_bin="hang_ready", reach=r"(?i)xwayland",
     desc="xwayland force, Xwayland reports its display, then hangs")
cond("xwl_die_later", xwl="force", xwl_bin="die_later", reach=r"(?i)xwayland",
     desc="xwayland force, Xwayland dies of SIGSEGV 1 s after it is up")
cond("xwl_hang_ipcexit", xwl="force", xwl_bin="hang", action=("ipc_exit", 0.3),
     desc="xwayland force, hung Xwayland, IPC `exit`")
cond("xwl_missing_sigterm", xwl="force", xwl_bin="missing", action=("sigterm", 0.3),
     desc="xwayland force, Xwayland missing, SIGTERM")
cond("xwl_enable_missing", xwl="enable", xwl_bin="missing", x11=True,
     reach=r"(?i)xwayland", desc="lazy Xwayland missing, an X client connects")
cond("xwl_enable_false", xwl="enable", xwl_bin="false", x11=True,
     reach=r"(?i)xwayland", desc="lazy Xwayland fails, an X client connects")
cond("xwl_enable_ok_x11_exit", xwl="enable", x11=True, action=("ipc_exit", 0.0),
     desc="lazy Xwayland starting for an X client, IPC `exit`")

_DFD = ('dfd=; while [ $# -gt 0 ]; do [ "$1" = -displayfd ] && dfd=$2; shift; done\n'
        'out=/proc/self/fd/$dfd\n')
XWL_SCRIPTS = {
    "ready_crash": "#!/bin/sh\n" + _DFD + "printf '1\\n' > $out\nkill -SEGV $$\n",
    "hang_partial": "#!/bin/sh\n" + _DFD + "printf 1 > $out\nexec sleep 600\n",
    "hang_ready": "#!/bin/sh\n" + _DFD + "printf '1\\n' > $out\nexec sleep 600\n",
    "false": "#!/bin/sh\nexit 1\n",
    "hang": "#!/bin/sh\nexec sleep 600\n",
    "crash": "#!/bin/sh\nkill -SEGV $$\n",
    # a real Xwayland that crashes 1 s after it started
    "die_later": "#!/bin/sh\nunset LD_LIBRARY_PATH LD_PRELOAD ASAN_OPTIONS UBSAN_OPTIONS "
                 "FUZZ_COV_SHM\n%s \"$@\" > \"$WLFZ_XWL_DIR/xwayland.log\" 2>&1 &\n"
                 "p=$!\nsleep 1\nkill -SEGV $p\nwait $p\n" % xwl.XWAYLAND_BIN,
}


# --------------------------------------------------------------------------
# one run
# --------------------------------------------------------------------------

def _fmt(v, d):
    return v.replace("{dir}", d) if isinstance(v, str) else v


def _sway_socks(run_dir, env_sock, pid):
    """([wayland-N sockets], sway's IPC socket or None). Other compositors'
    sockets may share the dir, so every wayland-N is a candidate, and the
    IPC socket is the one named after sway's pid (or $SWAYSOCK if sway
    could bind it)."""
    wls, sock = [], None
    try:
        names = sorted(os.listdir(run_dir))
    except OSError:
        names = []
    for n in names:
        if re.fullmatch(r"wayland-\d+", n):
            wls.append(os.path.join(run_dir, n))
        elif re.fullmatch(r"sway-ipc\.\d+\.%d\.sock" % pid, n):
            sock = os.path.join(run_dir, n)
    try:
        if env_sock and stat.S_ISSOCK(os.stat(env_sock).st_mode):
            sock = env_sock
    except OSError:
        pass
    return wls, sock


class Holder:
    """Other compositors' sockets and locks in the runtime dir."""

    def __init__(self):
        self.fds = []
        self.socks = []
        self.names = set()      # their socket paths
        self.parent = None

    def lock(self, run_dir, n, listen):
        fd = os.open(os.path.join(run_dir, "wayland-%d.lock" % n), os.O_CREAT | os.O_RDWR, 0o660)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.fds.append(fd)
        if listen:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.bind(os.path.join(run_dir, "wayland-%d" % n))
            s.listen(4)
            self.names.add(os.path.join(run_dir, "wayland-%d" % n))
            self.socks.append(s)

    def close(self):
        """Release everything; returns the outer sway's crash (status) or
        exit-time report, if it had one."""
        for s in self.socks:
            s.close()
        for fd in self.fds:
            os.close(fd)
        self.socks, self.fds = [], []
        st = None
        if self.parent is not None:
            st = self.parent.status()
            self.parent.stop()
            st = st or self.parent.exit_status
            self.parent = None
        return st


class Run:
    """One sway start under one condition. Never raises for sway's sake."""

    def __init__(self, args, name, wid):
        self.a = args
        self.name = name
        self.c = C[name]
        self.wid = wid
        self.res = {"condition": name}
        self.sent = set()          # signals the sweep sent
        self.dir = None

    def _inst(self):
        xw = self.c.get("xwl")
        inst = SwayInstance(worker_id=self.wid, root=self.a.root, coverage=False,
                            ubsan_halt=False, debug_log=True, base_dir=self.a.tmp)
        inst.xwayland = bool(xw)
        return inst

    def prepare(self):
        c = self.c
        inst = self.inst = self._inst()
        d = self.dir = tempfile.mkdtemp(prefix="wlfz-ss%d-" % self.wid, dir=self.a.tmp)
        inst.dir = d
        run = os.path.join(d, "run")
        os.mkdir(run, 0o700)
        strip = {"WAYLAND_DISPLAY", "DISPLAY", "WAYLAND_SOCKET", "LD_PRELOAD",
                 "SWAYSOCK", "I3SOCK", "XKB_CONFIG_ROOT", "XKB_DEFAULT_LAYOUT",
                 "XKB_DEFAULT_VARIANT", "XKB_DEFAULT_RULES", "XKB_DEFAULT_OPTIONS",
                 "XKB_DEFAULT_MODEL", "XDG_CONFIG_HOME", "XDG_CONFIG_DIRS"}
        env = {k: v for k, v in os.environ.items() if k not in strip}
        env.update({
            "XDG_RUNTIME_DIR": run, "HOME": d,
            "LD_LIBRARY_PATH": ":".join(inst.lib_path()),
            "PATH": os.path.join(self.a.root, "bin") + ":" + os.environ.get("PATH", ""),
            "ASAN_OPTIONS": asan_options(os.path.join(d, "asan")),
            "UBSAN_OPTIONS": ubsan_options(os.path.join(d, "asan"), False),
        })
        inst.setup(env)
        cfgp = os.path.join(d, "config")
        with open(cfgp) as f:
            base = f.read()
        if c.get("xwl"):
            base = base.replace("xwayland force", "xwayland %s" % c["xwl"])
        text = c["cfg_only"] if "cfg_only" in c else \
            c.get("cfg_pre", "") + base + c.get("cfg", "")
        with open(cfgp, "w") as f:
            f.write(_fmt(text, d))
        files = dict(c.get("files") or {})
        if c.get("default_config"):
            # the installed default config, copied to ~/.config/sway/config
            with open(os.path.join(self.a.root, "etc", "sway", "config")) as f:
                files[".config/sway/config"] = f.read()
        for fn, body in files.items():
            p = os.path.join(d, fn)
            if fn.endswith("/"):
                os.makedirs(p, exist_ok=True)
                os.chmod(p, body if isinstance(body, int) else 0o500)
            else:
                os.makedirs(os.path.dirname(p), exist_ok=True)
                with open(p, "w") as f:
                    f.write(_fmt(body, d))
        for fn, mode in (c.get("chmod") or {}).items():
            os.chmod(os.path.join(d, fn), mode)
        for k, v in (c.get("env") or {}).items():
            if v is None:
                env.pop(k, None)
            else:
                env[k] = _fmt(v, d)
        # runtime dir
        rt = c.get("runtime")
        self.run_dir = run
        if rt == "unset":
            env.pop("XDG_RUNTIME_DIR")
        elif rt == "missing":
            env["XDG_RUNTIME_DIR"] = self.run_dir = os.path.join(d, "nope")
        elif rt == "ro":
            os.chmod(run, 0o500)
        elif rt == "file":
            env["XDG_RUNTIME_DIR"] = self.run_dir = os.path.join(d, "rtfile")
            open(self.run_dir, "w").close()
        elif rt == "shared":
            env["XDG_RUNTIME_DIR"] = self.run_dir = "/tmp"
        elif rt == "root_ro":
            env["XDG_RUNTIME_DIR"] = self.run_dir = "/usr"
        elif rt == "open":
            os.chmod(run, 0o755)
        elif rt == "long":
            # sun_path is 108 bytes: "/wayland-1" fits in a 92-byte dir,
            # "/sway-ipc.UID.PID.sock" (at least 20 more) doesn't
            p = run
            while len(p) < 92:
                p = os.path.join(p, "x" * max(1, min(60, 92 - len(p) - 1)))
            os.makedirs(p, mode=0o700)
            env["XDG_RUNTIME_DIR"] = self.run_dir = p
        # Wayland display
        self.holder = Holder()
        dp = c.get("display")
        if dp == "taken":
            self.holder.lock(run, 1, True)
        elif dp == "locked":
            for n in range(0, 33):
                self.holder.lock(run, n, True)
        elif dp == "stale":
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.bind(os.path.join(run, "wayland-1"))
            s.close()
            open(os.path.join(run, "wayland-1.lock"), "w").close()
        elif dp == "nested":
            parent = SwayInstance(worker_id=1000 + self.wid, root=self.a.root,
                                  coverage=False, ubsan_halt=False, base_dir=self.a.tmp)
            parent.xwayland = False
            parent.collect_exit = True
            self.holder.parent = parent
            parent.start(timeout=self.a.start_timeout)
            pe = parent.env()
            env["WAYLAND_DISPLAY"] = os.path.join(pe["XDG_RUNTIME_DIR"], pe["WAYLAND_DISPLAY"])
            env["WLR_BACKENDS"] = "wayland"
        # Xwayland binary
        xb = c.get("xwl_bin")
        if xb == "missing":
            env["WLR_XWAYLAND"] = os.path.join(d, "no-xwayland")
        elif xb:
            p = os.path.join(d, "xwl-%s.sh" % xb)
            with open(p, "w") as f:
                f.write(XWL_SCRIPTS[xb])
            os.chmod(p, 0o755)
            env["WLR_XWAYLAND"] = p
        # argv
        argv = [os.path.join(self.a.root, "bin", "sway"), "-d"]
        cf_ = c.get("config")
        if cf_ == "missing":
            argv += ["-c", os.path.join(d, "nope.conf")]
        elif cf_ == "dir":
            argv += ["-c", d]
        elif cf_ == "unreadable":
            os.chmod(cfgp, 0)
            argv += ["-c", cfgp]
        elif cf_ != "none":
            argv += ["-c", cfgp]
        if c.get("validate"):
            argv.append("-C")
        argv += [_fmt(x, d) for x in c.get("args", ())]
        self.env, self.argv = env, argv
        # sway binds $SWAYSOCK only if nothing is there yet
        self.env_sock = env.get("SWAYSOCK")
        if self.env_sock and os.path.lexists(self.env_sock):
            self.env_sock = None

    # -- liveness
    def up(self):
        """Wayland sync and IPC GET_VERSION both answer."""
        wls, sock = _sway_socks(self.run_dir, self.env_sock, self.proc.pid)
        if not sock or not any(wl_sync(wl, 1.0) for wl in wls
                               if wl not in self.holder.names):
            return False
        if ipc_request(sock, IPC_GET_VERSION, timeout=1.0) is None:
            return False
        self.sock = sock
        return True

    def alive(self):
        return self.proc.poll() is None

    def ipc(self, cmd, timeout=3.0):
        return ipc_request(self.sock, IPC_RUN_COMMAND, cmd.encode(), timeout)

    def signal(self, sig):
        self.sent.add(sig)
        try:
            os.kill(self.proc.pid, sig)
        except ProcessLookupError:
            pass

    def run(self):
        a, c, r = self.a, self.c, self.res
        try:
            self.prepare()
        except Exception as e:      # a condition that can't be set up here
            r.update(outcome="skipped", why="%s: %s" % (type(e).__name__, e))
            self.cleanup()
            return r
        r["argv"] = self.argv[1:]
        log = open(os.path.join(self.dir, "sway.log"), "wb")
        t0 = time.monotonic()
        self.proc = subprocess.Popen(self.argv, env=self.env, stdin=subprocess.DEVNULL,
                                     stdout=log, stderr=subprocess.STDOUT,
                                     start_new_session=True, close_fds=True, cwd=self.dir)
        log.close()
        self.sock = None
        act, delay = c.get("action", (None, 0.0))
        is_up = False
        acted = False
        hang = None
        deadline = t0 + a.start_timeout
        # wait for up/exit; the action fires at its delay, up or not
        while time.monotonic() < deadline and self.alive():
            el = time.monotonic() - t0
            if act in ("sigterm", "sigint") and not acted and el >= delay and \
                    (is_up or not c.get("sub")):
                self.signal(signal.SIGTERM if act == "sigterm" else signal.SIGINT)
                acted = True
                break
            if not is_up and not c.get("validate"):
                is_up = self.up()
                if is_up:
                    r["up_s"] = round(el, 2)
                    self.on_up(r)
            if act == "ipc_exit" and not acted and el >= delay and self.sock:
                rep = self.ipc("exit")
                r["ipc_exit_reply"] = rep
                acted = True
                break
            if is_up and act not in ("sigterm", "sigint", "ipc_exit"):
                break
            time.sleep(0.01)
        r["up"] = is_up
        if self.alive() and not acted and not c.get("validate") and not is_up \
                and act != "wait_exit":
            hang = "start"          # alive, never came up
        if self.alive() and is_up and not acted:
            self.after_up(r)
        if act == "wait_exit" and not self.alive():
            r["self_exit"] = True
        if self.alive() and hang is None and not acted:
            if c.get("validate"):
                pass                # sway should exit on its own
            elif act in ("wait_exit", "parent_exit"):
                # sway should exit by itself; if it lingers, that is noted
                # (self_exit false), and it is told to exit
                if act == "parent_exit":
                    pst = self.holder.close()
                    if pst:
                        r["parent_status"] = {k: pst.get(k)
                                              for k in ("kind", "summary", "stack_sig")}
                end = time.monotonic() + 5.0
                while self.alive() and time.monotonic() < end:
                    time.sleep(0.02)
                r["self_exit"] = not self.alive()
                if self.alive():
                    self.signal(signal.SIGTERM)
            else:
                self.signal(signal.SIGTERM)
        exit_deadline = time.monotonic() + a.exit_timeout
        while hang is None and self.alive() and time.monotonic() < exit_deadline:
            time.sleep(0.02)
        if hang is None and self.alive():
            hang = "exit"
        r["elapsed_s"] = round(time.monotonic() - t0, 2)
        self.finish(r, hang)
        return r

    def on_up(self, r):
        """At once when sway is up: a status bar subscribes, an X client
        connects (before an early exit action)."""
        c = self.c
        if c.get("sub"):
            self.sub = subprocess.Popen([sys.executable, "-I", IPCSUB, self.sock,
                                         os.path.join(self.dir, "ipcsub.json")],
                                        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                        stderr=subprocess.DEVNULL)
            if select.select([self.sub.stdout], [], [], 2.0)[0]:
                r["sub_ready"] = bool(self.sub.stdout.readline())
        if c.get("x11"):
            r["x11_connect"] = self.x11_connect(wait="action" not in c)

    def after_up(self, r):
        c = self.c
        replies = []
        for cmd in c.get("ipc", ()):
            rep = self.ipc(cmd)
            replies.append(bool(rep and rep[0].get("success")))
        if replies:
            r["ipc_ok"] = replies
        if c.get("xwl") and not c.get("x11"):
            # give a forced Xwayland time to start (or fail)
            end = time.monotonic() + 3.0
            while time.monotonic() < end and self.alive():
                if xwl.display_of(self.proc.pid) is not None and \
                        xwl.wm_ready(xwl.display_of(self.proc.pid)):
                    r["x11_ready"] = True
                    break
                if xwl.exits(self.dir):
                    break
                time.sleep(0.1)
            if c.get("xwl_bin") == "die_later":
                time.sleep(1.5)
        time.sleep(0.3)

    def x11_connect(self, wait=True):
        """An X client connecting to sway's lazy X display (which starts
        Xwayland); wait=False doesn't wait for the X server's reply."""
        dpy = xwl.display_of(self.proc.pid)
        if dpy is None:
            return "no display"
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(3.0)
        try:
            s.connect("/tmp/.X11-unix/X%d" % dpy)
            s.sendall(struct.pack("<BxHHHHxx", ord("l"), 11, 0, 0, 0))
            if not wait:
                self.x11_sock = s
                s = None
                return "sent"
            return "reply" if s.recv(8) else "eof"
        except OSError as e:
            return "error: %s" % e
        finally:
            if s is not None:
                s.close()

    # -- classification
    def _sway_reports(self):
        pid = self.proc.pid
        out, child = [], 0
        for p in sorted(glob.glob(os.path.join(self.dir, "asan.*"))):
            try:
                text = open(p, "rb").read(4 << 20).decode("utf-8", "replace")
            except OSError:
                continue
            if p.endswith(".%d" % pid):
                out.append(text)
            else:
                child += 1
        return "\n".join(out), child

    def _log_tail(self, n=1 << 20):
        try:
            with open(os.path.join(self.dir, "sway.log"), "rb") as f:
                f.seek(0, os.SEEK_END)
                f.seek(max(0, f.tell() - n))
                return f.read().decode("utf-8", "replace")
        except OSError:
            return ""

    def finish(self, r, hang):
        rules = sway_instance.RULES
        st = None
        if hang:
            self.inst.proc = self.proc
            text, info = self.inst.hang_capture()
            if text:
                with open(os.path.join(self.dir, "hang-stacks.txt"), "w") as f:
                    f.write(text)
            samples = classify.parse_hang_samples(text, self.proc.pid)
            if not samples and self.alive():
                self.sent.add(signal.SIGABRT)
                try:
                    os.kill(self.proc.pid, signal.SIGABRT)
                    self.proc.wait(8)
                except (ProcessLookupError, subprocess.TimeoutExpired):
                    pass
            self.kill()
            reps, child = self._sway_reports()
            st = classify.classify(reps, self._log_tail(4 << 20), None, None, hang=True,
                                   ubsan_fatal=False, rules=rules, hang_samples=samples,
                                   hang_info=info)
            st["hang_stacks"] = text[-65536:]
            st["hang_phase"] = hang
        else:
            self.kill()
            time.sleep(0.05)
            rc = self.proc.returncode
            reps, child = self._sway_reports()
            st = classify.classify(reps, self._log_tail(4 << 20),
                                   rc if rc >= 0 else None, -rc if rc < 0 else None,
                                   ubsan_fatal=False, rules=rules)
        r["exit_code"] = st.get("exit_code")
        r["signal"] = st.get("signal")
        r["kind"] = st["kind"]
        r["summary"] = st["summary"]
        r["stack_sig"] = st["stack_sig"]
        r["child_reports"] = child
        finding = st["kind"] in ("asan", "assert", "ubsan", "hang") or \
            (st["kind"] == "signal" and st.get("signal") not in self.sent)
        r["finding"] = finding
        # non-fatal UBSan sites in sway's own report
        sites = []
        blocks, _ = classify.ubsan_blocks(reps, final=True)
        for s, e, _m in blocks:
            bt = reps[s:e]
            hm = classify._UB_HEAD_RE.match(bt.split("\n", 1)[0])
            if hm:
                sites.append(classify.parse_ubsan_site(bt, hm, rules))
        r["ubsan"] = [s["key"] for s in sites]
        log = self._log_tail()
        reach = self.c.get("reach")
        if reach == "@up":
            r["reached"] = bool(r.get("up"))
        elif reach == "@exit":
            r["reached"] = r["kind"] == "exit" or finding
        elif reach:
            r["reached"] = bool(re.search(reach, log))
        errs = [l for l in log.splitlines() if re.search(r"\[(ERROR)\]", l)]
        r["errors"] = [re.sub(r"^\S+ \S+ ", "", l)[:200] for l in errs[-3:]]
        xs = xwl.exits(self.dir)
        if xs:
            r["xwayland_exits"] = [code for _, code in xs]
        self.status, self.sites = st, sites

    def kill(self):
        if self.proc.poll() is None:
            try:
                os.killpg(self.proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            self.sent.add(signal.SIGKILL)
        self.proc.wait()
        try:
            os.killpg(self.proc.pid, signal.SIGKILL)   # stragglers (swaynag, exec)
        except (ProcessLookupError, PermissionError):
            pass
        xs = getattr(self, "x11_sock", None)
        if xs is not None:
            xs.close()
            self.x11_sock = None
        sub = getattr(self, "sub", None)
        if sub is not None:
            sub.terminate()
            sub.wait()
            sub.stdout.close()
            self.sub = None

    def cleanup(self):
        if getattr(self, "proc", None) is not None and self.proc.poll() is None:
            self.kill()
        h = getattr(self, "holder", None)
        if h is not None:
            pst = h.close()
            if pst:
                self.res["parent_status"] = {k: pst.get(k) for k in ("kind", "summary",
                                                                       "stack_sig")}
        if self.dir:
            for root, dirs, _ in os.walk(self.dir):
                for x in dirs:
                    try:
                        os.chmod(os.path.join(root, x), 0o700)
                    except OSError:
                        pass
            try:
                os.chmod(os.path.join(self.dir, "config"), 0o600)
            except OSError:
                pass
            shutil.rmtree(self.dir, ignore_errors=True)


def run_condition(args, name, wid):
    run = Run(args, name, wid)
    try:
        r = run.run()
        return r, run
    except Exception as e:
        run.res.update(outcome="error", why="%s: %s" % (type(e).__name__, e))
        try:
            run.kill()
        except Exception:
            pass
        return run.res, run


# --------------------------------------------------------------------------
# buckets (engine format)
# --------------------------------------------------------------------------

def bucket_of(st, name):
    """(subdir, key): hangs with a stack and crashes as the engine keys
    them; a hang without a stack by its condition (as the engine keys one
    by its program)."""
    if st["kind"] == "hang":
        hs = classify.hang_stack_sig(st)
        return "hangs", hang_key(hs) if hs else \
            hashlib.sha1(("startup|" + name).encode()).hexdigest()[:12]
    return "crashes", sig_hash_of(st["stack_sig"], st.get("summary"))


def write_bucket(args, run, confirmed, lock):
    st, name = run.status, run.name
    sub, key = bucket_of(st, name)
    d = os.path.join(args.out, sub, key)
    with lock:
        os.makedirs(d, exist_ok=True)
        rj = os.path.join(d, "repro.json")
        old = {}
        if os.path.exists(rj):
            old = json.load(open(rj))
        conds = sorted(set(old.get("conditions", [])) | {name})
        first = old.get("condition", name)
        if first != name:
            # another condition's bucket: add this one, keep its artifacts
            old["conditions"] = conds
            old["confirmed"] = bool(confirmed or old.get("confirmed"))
            with open(rj, "w") as f:
                json.dump(old, f, indent=2)
            return d
        repro = {"kind": st["kind"], "build": args.label, "sweep": "startup",
                 "stack_sig": st["stack_sig"], "summary": st["summary"],
                 "confirmed": bool(confirmed or old.get("confirmed")), "minimized": False,
                 "programs": [], "exit_code": st.get("exit_code"), "signal": st.get("signal"),
                 "condition": first, "conditions": conds,
                 "condition_desc": C[first].get("desc", "")}
        if C[first].get("xwl_bin") in XWL_SCRIPTS:
            # not the real Xwayland: a script standing in for a broken one
            repro["fake_xwayland"] = True
            repro["condition_note"] = ("fake Xwayland: WLR_XWAYLAND is a script (%s) that "
                                       "imitates a broken Xwayland" % C[first]["xwl_bin"])
        if st["kind"] == "hang":
            repro["hang"] = st.get("hang")
            repro["hang_phase"] = st.get("hang_phase")
            repro["bucket_key"] = "stack" if classify.hang_stack_sig(st) else "condition"
        with open(rj, "w") as f:
            json.dump(repro, f, indent=2)
        with open(os.path.join(d, "report.txt"), "w") as f:
            if st["kind"] == "hang":
                h = st.get("hang") or {}
                f.write("stack_sig: %s\nkind: hang\nconfirmed: %s\nhang type: %s  cpu: %s  "
                        "samples: %s  source: %s  phase: %s\ncondition: %s\n\n"
                        "--- hot path ---\n%s\n\n--- stacks ---\n%s\n\n%s\n"
                        "--- log tail ---\n%s\n" % (
                            st["stack_sig"], confirmed, h.get("type"), h.get("cpu"),
                            h.get("samples"), h.get("source"), st.get("hang_phase"), name,
                            "\n".join(h.get("frames") or []), st.get("hang_stacks", ""),
                            st.get("report", ""), st.get("log_tail", "")))
            else:
                f.write("stack_sig: %s\nkind: %s\nconfirmed: %s minimized: False\n"
                        "condition: %s\n\n%s\n\n--- log tail ---\n%s\n" % (
                            st["stack_sig"], st["kind"], confirmed, name,
                            st.get("report", ""), st.get("log_tail", "")))
        shutil.copy(os.path.join(run.dir, "sway.log"), os.path.join(d, "sway.log"))
        write_run_sh(args, d, name)
    return d


def write_ubsan(args, run, lock):
    for s in run.sites:
        d = os.path.join(args.out, "ubsan", s["key"])
        with lock:
            if os.path.exists(os.path.join(d, "site.json")):
                continue
            os.makedirs(d, exist_ok=True)
            with open(os.path.join(d, "site.json"), "w") as f:
                json.dump({"key": s["key"], "loc": s.get("loc"), "type": s.get("type"),
                           "summary": s.get("summary"), "stack_sig": s.get("stack_sig"),
                           "first_seen_ts": time.time(), "hits": 1,
                           "build": args.label, "sweep": "startup",
                           "condition": run.name}, f, indent=2)
            with open(os.path.join(d, "report.txt"), "w") as f:
                f.write(s.get("report", ""))
            write_run_sh(args, d, run.name)


def write_run_sh(args, d, name):
    tgt = ("--build %s" % args.build) if args.build else ("--root %s" % shlex.quote(args.root))
    with open(os.path.join(d, "run.sh"), "w") as f:
        f.write("#!/bin/sh\n# re-run the startup condition %s (targets/sway/startup_sweep.py)\n"
                "exec \"${WLFZ:-.}/targets/sway/startup_sweep.py\" %s --only %s "
                "--out \"${1:-startup-rerun}\"\n" % (name, tgt, name))
    os.chmod(os.path.join(d, "run.sh"), 0o755)


# --------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------

def has_xwayland_support(root):
    """Xwayland compiled in (whether or not build.sh's instances run it)."""
    if sway_instance.build_info(root).get("xwayland"):
        return True
    for h in glob.glob(os.path.join(root, "include", "wlroots*", "wlr", "config.h")):
        with open(h) as f:
            if re.search(r"^#define WLR_HAS_XWAYLAND 1", f.read(), re.M):
                return True
    return False


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--root", help="installed sway prefix")
    ap.add_argument("--build", help="build variant (targets/sway/build.sh)")
    ap.add_argument("--out", help="output directory")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--only", help="comma-separated conditions (prefix* globs)")
    ap.add_argument("--skip-xwayland", action="store_true",
                    help="leave out the xwl_* conditions")
    ap.add_argument("--start-timeout", type=float, default=30.0)
    ap.add_argument("--exit-timeout", type=float, default=15.0)
    ap.add_argument("--tmp", default=None, help="where instance dirs go (default $TMPDIR)")
    ap.add_argument("--list", action="store_true")
    a = ap.parse_args()
    if a.list:
        for n, c in C.items():
            print("%-28s %s" % (n, c.get("desc", "")))
        return 0
    if not a.out or not (a.root or a.build):
        ap.error("--out and --root or --build are required")
    if a.build and not a.root:
        a.root = sway_instance.build_root(a.build)
    a.root = os.path.abspath(a.root)
    m = re.search(r"/inst-([\w-]+)/opt/sway/?$", a.root)
    a.label = a.build or (m.group(1) if m else a.root)
    a.tmp = a.tmp or tempfile.gettempdir()
    names = list(C)
    if a.only:
        pats = a.only.split(",")
        names = [n for n in names if any(n == p or (p.endswith("*") and n.startswith(p[:-1]))
                                         for p in pats)]
        unknown = [p for p in pats if not p.endswith("*") and p not in C]
        if unknown:
            ap.error("unknown condition(s): %s (see --list)" % ", ".join(unknown))
    if a.skip_xwayland or not has_xwayland_support(a.root):
        names = [n for n in names if not C[n].get("xwl")]
    if os.geteuid() == 0:
        sys.stderr.write("startup_sweep: running as root, permission conditions are moot\n")
    os.makedirs(a.out, exist_ok=True)
    lock = threading.Lock()
    wids = list(range(a.jobs))
    wid_lock = threading.Lock()
    resf = open(os.path.join(a.out, "results.jsonl"), "a")

    def job(name):
        with wid_lock:
            wid = wids.pop()
        run = run2 = None
        try:
            # racy conditions run up to `reps` times, until one finds something
            for i in range(C[name].get("reps", 1)):
                if run is not None:
                    run.cleanup()
                r, run = run_condition(a, name, wid)
                r["rep"] = i + 1
                if getattr(run, "sites", None):
                    write_ubsan(a, run, lock)
                if r.get("finding"):
                    break
            st = getattr(run, "status", None)
            if r.get("finding") and st is not None:
                r2, run2 = run_condition(a, name, wid)
                st2 = getattr(run2, "status", None)
                conf = bool(r2.get("finding") and st2 is not None and
                            bucket_of(st2, name) == bucket_of(st, name))
                r["confirmed"] = conf
                r["bucket"] = os.path.relpath(write_bucket(a, run, conf, lock), a.out)
            if run.dir and os.path.exists(os.path.join(run.dir, "sway.log")):
                os.makedirs(os.path.join(a.out, "logs"), exist_ok=True)
                shutil.copy(os.path.join(run.dir, "sway.log"),
                            os.path.join(a.out, "logs", name + ".log"))
            with lock:
                resf.write(json.dumps(r, sort_keys=True, default=str) + "\n")
                resf.flush()
                flag = "FINDING" if r.get("finding") else (r.get("outcome") or "ok")
                print("%-28s %-8s up=%-5s %s %s%s" % (
                    name, flag, r.get("up"), r.get("kind"),
                    (r.get("summary") or r.get("why") or "")[:70],
                    "" if r.get("reached", True) else "  [not reached]"), flush=True)
            return r
        finally:
            for x in (run, run2):
                if x is not None:
                    x.cleanup()
            with wid_lock:
                wids.append(wid)

    with cf.ThreadPoolExecutor(a.jobs) as ex:
        res = list(ex.map(job, names))
    resf.close()
    found = [r for r in res if r.get("finding")]
    vac = [r["condition"] for r in res if r.get("reached") is False]
    skipped = [r["condition"] for r in res if r.get("outcome") in ("skipped", "error")]
    summ = {"runs": len(res), "findings": len(found),
            "ubsan_sites": sorted({k for r in res for k in r.get("ubsan") or []}),
            "buckets": sorted({r["bucket"] for r in found if r.get("bucket")}),
            "not_reached": vac, "skipped": skipped}
    with open(os.path.join(a.out, "summary.json"), "w") as f:
        json.dump(summ, f, indent=2)
    print("%d runs, %d findings in %d buckets; not reached: %s; skipped: %s" % (
        len(res), len(found), len(summ["buckets"]), ", ".join(vac) or "-",
        ", ".join(skipped) or "-"))
    return 0


if __name__ == "__main__":
    sys.exit(main())

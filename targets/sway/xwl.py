"""Xwayland for the sway target: the launcher pieces and the attribution of
an Xwayland death. Stdlib only.

With Xwayland on, sway gets `xwayland force` (started at boot; the lazy
mode gives Xwayland `-terminate`, and wlroots does not restart an
Xwayland that lived less than 5 s, so later programs would run against no
X server) and WLR_XWAYLAND points at wrapper(): it removes the sanitizer
and coverage environment the harness gives sway (Xwayland would load the
instrumented libwayland/pixman/libdrm, write into the coverage map and
leave asan.* files that classify as sway crashes), sends Xwayland's
output to <dir>/xwayland.log and records each start and exit in
<dir>/xwayland.status.

ready(): wlroots writes sway's pid into /tmp/.X<n>-lock; the display is
ready once its X server answers and a window manager has set
_NET_SUPPORTING_WM_CHECK on the root window. Clients get it as
WLFZ_DISPLAY (not DISPLAY: the x11 op never falls back to the user's own
X server).

Attribution: sway dying is classified as before (frames in wlroots'
xwayland/ and sway's desktop/xwayland.c are sway's own). Xwayland dying
while sway lives is status kind "xwayland", stack_sig "xwayland|<what
Xwayland said>", never mixed with sway's crashes.
"""

import os
import re
import socket
import struct

XWAYLAND_BIN = "/usr/bin/Xwayland"
STATUS = "xwayland.status"
LOG = "xwayland.log"

WRAPPER = """#!/bin/sh
# Xwayland under a fuzzed sway (WLR_XWAYLAND): see targets/sway/xwl.py
d=$WLFZ_XWL_DIR
unset LD_LIBRARY_PATH LD_PRELOAD ASAN_OPTIONS UBSAN_OPTIONS LSAN_OPTIONS FUZZ_COV_SHM WLFZ_XWL_DIR
echo "start $$" >> "$d/xwayland.status"
"${WLFZ_XWAYLAND_BIN:-%s}" "$@" >> "$d/xwayland.log" 2>&1
rc=$?
echo "exit $$ $rc" >> "$d/xwayland.status"
exit $rc
""" % XWAYLAND_BIN


def write_wrapper(inst_dir):
    p = os.path.join(inst_dir, "xwayland-wrap.sh")
    with open(p, "w") as f:
        f.write(WRAPPER)
    os.chmod(p, 0o755)
    return p


def display_of(pid):
    """The X display number whose lock file holds pid, or None."""
    try:
        names = os.listdir("/tmp")
    except OSError:
        return None
    for n in names:
        m = re.fullmatch(r"\.X(\d+)-lock", n)
        if not m:
            continue
        try:
            with open(os.path.join("/tmp", n)) as f:
                # "%10d" and wlroots writes the terminating NUL too
                if int(f.read().replace("\0", "").strip() or "0") == pid:
                    return int(m.group(1))
        except (OSError, ValueError):
            continue
    return None


def _pad4(n):
    return (n + 3) & ~3


def _recv_exact(s, n):
    b = b""
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c:
            raise OSError("eof")
        b += c
    return b


def wm_ready(display, timeout=0.5):
    """True if X display `display` answers and a window manager has set
    _NET_SUPPORTING_WM_CHECK on its root window."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect("/tmp/.X11-unix/X%d" % display)
        # connection setup: little endian, protocol 11.0, no authorization
        s.sendall(struct.pack("<BxHHHHxx", ord("l"), 11, 0, 0, 0))
        head = _recv_exact(s, 8)
        if head[0] != 1:
            return False
        extra = _recv_exact(s, struct.unpack_from("<H", head, 6)[0] * 4)
        reply = head + extra
        vendor_len = struct.unpack_from("<H", reply, 24)[0]
        nformats = reply[29]
        root = struct.unpack_from("<I", reply, 40 + _pad4(vendor_len) + 8 * nformats)[0]
        # InternAtom(only_if_exists) "_NET_SUPPORTING_WM_CHECK"
        name = b"_NET_SUPPORTING_WM_CHECK"
        s.sendall(struct.pack("<BBHHxx", 16, 1, 2 + _pad4(len(name)) // 4, len(name)) +
                  name + b"\0" * (_pad4(len(name)) - len(name)))
        r = _recv_exact(s, 32)
        if r[0] != 1:
            return False
        atom = struct.unpack_from("<I", r, 8)[0]
        if not atom:
            return False
        # GetProperty(root, atom, AnyPropertyType, 0, 1)
        s.sendall(struct.pack("<BBHIIIII", 20, 0, 6, root, atom, 0, 0, 1))
        r = _recv_exact(s, 32)
        if r[0] != 1:
            return False
        _recv_exact(s, struct.unpack_from("<I", r, 4)[0] * 4)
        fmt, nvalues = r[1], struct.unpack_from("<I", r, 16)[0]
        return fmt == 32 and nvalues >= 1
    except (OSError, struct.error, IndexError):
        return False
    finally:
        s.close()


def ready_env(pid):
    """Client env additions once sway's X display is managed, else None."""
    d = display_of(pid)
    if d is None or not wm_ready(d):
        return None
    return {"WLFZ_DISPLAY": ":%d" % d}


def exits(inst_dir):
    """[(wrapper pid, exit code)] of every Xwayland that exited."""
    out = []
    try:
        with open(os.path.join(inst_dir, STATUS)) as f:
            for line in f:
                p = line.split()
                if len(p) == 3 and p[0] == "exit":
                    out.append((int(p[1]), int(p[2])))
    except (OSError, ValueError):
        pass
    return out


def _log_tail(inst_dir, n=65536):
    try:
        with open(os.path.join(inst_dir, LOG), "rb") as f:
            f.seek(0, os.SEEK_END)
            f.seek(max(0, f.tell() - n))
            return f.read().decode("utf-8", "replace")
    except OSError:
        return ""


def _norm(s):
    """Stable bucket text: no ids, addresses or counts."""
    s = re.sub(r"0x[0-9a-fA-F]+", "ADDR", s)
    s = re.sub(r"@\d+", "@N", s)
    s = re.sub(r"\d+", "N", s)
    return re.sub(r"\s+", " ", s).strip()[:160]


def classify_death(inst_dir):
    """A status dict for an Xwayland that died while sway lived, or None."""
    ex = exits(inst_dir)
    if not ex:
        return None
    code = ex[0][1]
    log = _log_tail(inst_dir)
    lines = [l.strip() for l in log.splitlines()]
    summary = None
    # a protocol error sway posted to Xwayland's Wayland connection
    for l in lines:
        m = re.search(r"(\w+@\d+): error (\d+): (.*)$", l)
        if m:
            summary = "protocol error from compositor: %s: error %s: %s" % m.groups()
            break
    if summary is None:
        for i, l in enumerate(lines):
            if "Fatal server error" in l:
                nxt = next((x for x in lines[i + 1:] if x and x != "(EE)"), "")
                summary = "Fatal server error: " + re.sub(r"^\(EE\)\s*", "", nxt)
                break
    if summary is None:
        for l in lines:
            if "Caught signal" in l or "failed to dispatch Wayland events" in l:
                summary = re.sub(r"^\(EE\)\s*", "", l)
                break
    if summary is None:
        summary = ("killed by signal %d" % (code - 128)) if code > 128 else \
            "exited with status %d" % code
    # frames of Xwayland's own backtrace, when it has symbols
    frames = []
    for l in lines:
        m = re.match(r"\(EE\)\s+\d+: (\S+) \(([A-Za-z_]\w*)\+0x", l)
        if m and os.path.basename(m.group(1)) == "Xwayland" and m.group(2) not in (
                "xorg_backtrace", "OsSigHandler", "OsAbort", "AbortServer", "FatalError"):
            frames.append(m.group(2))
    sig = "xwayland|" + ("|".join(frames[:3]) if frames else _norm(summary))
    return {
        "kind": "xwayland",
        "exit_code": code if code < 128 else None,
        "signal": code - 128 if code > 128 else None,
        "summary": "Xwayland died: " + summary,
        "stack_sig": sig,
        "report": log[-16384:],
        "log_tail": log[-8192:],
    }


"""End a session lock that a program left behind, as a restarted screen
locker does.

A program whose lock client disconnects while locked leaves sway locked
with an abandoned lock (lock.c `handle_abandon`), and the instance stays
locked for every later program until one of them locks and unlocks. sway
lets a new lock client replace an abandoned lock, so this connects, binds
ext_session_lock_manager_v1, locks, and at once unlocks and destroys.
When the session is not locked, that is a plain lock and unlock.

Raw Wayland wire protocol, Python 3 stdlib only.
"""
import os
import select
import socket
import struct
import time

WL_DISPLAY = 1
REGISTRY, CB_GLOBALS, MANAGER, LOCK, CB_LOCK, CB_DONE = 2, 3, 4, 5, 6, 7
IFACE = "ext_session_lock_manager_v1"


def _req(oid, opcode, payload=b""):
    return struct.pack("<II", oid, ((8 + len(payload)) << 16) | opcode) + payload


def _string(s):
    b = s.encode() + b"\0"
    return struct.pack("<I", len(b)) + b + b"\0" * (-len(b) % 4)


class _Conn:
    def __init__(self, path, deadline):
        self.deadline = deadline
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.s.settimeout(max(0.05, deadline - time.monotonic()))
        try:
            self.s.connect(path)
        except OSError:
            self.s.close()
            raise
        self.buf = b""

    def send(self, data):
        self.s.sendall(data)

    def events(self):
        """Yield (object id, opcode, payload) until the deadline."""
        while True:
            while len(self.buf) >= 8:
                oid, w = struct.unpack_from("<II", self.buf)
                size = w >> 16
                if size < 8:
                    raise OSError("bad message size")
                if len(self.buf) < size:
                    break
                payload = self.buf[8:size]
                self.buf = self.buf[size:]
                yield oid, w & 0xffff, payload
            left = self.deadline - time.monotonic()
            if left <= 0 or not select.select([self.s], [], [], left)[0]:
                raise OSError("timeout")
            data = self.s.recv(65536)
            if not data:
                raise OSError("connection closed")
            self.buf += data

    def wait_done(self, cb, on_event=None):
        for oid, op, payload in self.events():
            if oid == WL_DISPLAY and op == 0:
                raise OSError("protocol error")
            if oid == cb and op == 0:
                return
            if on_event:
                on_event(oid, op, payload)

    def close(self):
        self.s.close()


def reset(wayland_socket, timeout=2.0):
    """Lock and unlock once. Returns "unlocked" (the session is unlocked
    now), "busy" (a live lock client holds the lock), "no_manager", or
    "error: ..."."""
    deadline = time.monotonic() + timeout
    try:
        c = _Conn(wayland_socket, deadline)
    except OSError as e:
        return "error: %s" % e
    try:
        c.send(_req(WL_DISPLAY, 1, struct.pack("<I", REGISTRY)) +
               _req(WL_DISPLAY, 0, struct.pack("<I", CB_GLOBALS)))
        name = []

        def on_global(oid, op, payload):
            if oid == REGISTRY and op == 0:
                n, ln = struct.unpack_from("<II", payload)
                if payload[8:8 + ln - 1].decode("latin-1") == IFACE:
                    name.append(n)

        c.wait_done(CB_GLOBALS, on_global)
        if not name:
            return "no_manager"
        c.send(_req(REGISTRY, 0, struct.pack("<I", name[0]) + _string(IFACE) +
                    struct.pack("<II", 1, MANAGER)) +
               _req(MANAGER, 1, struct.pack("<I", LOCK)) +
               _req(WL_DISPLAY, 0, struct.pack("<I", CB_LOCK)))
        got = []

        def on_lock(oid, op, payload):
            if oid == LOCK:
                got.append(op)      # 0 locked, 1 finished

        c.wait_done(CB_LOCK, on_lock)
        if 0 in got and 1 not in got:
            c.send(_req(LOCK, 2) + _req(WL_DISPLAY, 0, struct.pack("<I", CB_DONE)))
            c.wait_done(CB_DONE)
            return "unlocked"
        c.send(_req(LOCK, 0) + _req(WL_DISPLAY, 0, struct.pack("<I", CB_DONE)))
        c.wait_done(CB_DONE)
        return "busy"
    except (OSError, struct.error, UnicodeError) as e:
        return "error: %s" % e
    finally:
        c.close()


def reset_retry(wayland_socket, tries=4, gap=0.05, timeout=2.0):
    """reset(); a lock client that just exited may still hold the lock
    until sway reads its hangup, so "busy" is retried a few times."""
    r = "busy"
    for i in range(tries):
        r = reset(wayland_socket, timeout)
        if r != "busy" or i + 1 == tries:
            return r
        time.sleep(gap * (i + 1))
    return r


if __name__ == "__main__":
    import sys
    d = os.environ.get("XDG_RUNTIME_DIR", "")
    print(reset_retry(os.path.join(d, sys.argv[1] if len(sys.argv) > 1 else
                                   os.environ.get("WAYLAND_DISPLAY", "wayland-0"))))

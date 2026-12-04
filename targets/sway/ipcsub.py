#!/usr/bin/env python3
"""A passive sway IPC client, as a status bar is (swaybar, waybar).

    ipcsub.py SWAYSOCK STATS_JSON [INVALID_TXT]

Subscribes to every event type, then reads and parses each event until
sway goes away. Like waybar's sway modules, it answers a workspace,
window, output or input event with GET_WORKSPACES, GET_TREE, GET_OUTPUTS
or GET_INPUTS, a mode event with GET_BINDING_STATE and a bar event with
GET_BAR_CONFIG, with at most one request in flight. Every QUERY_EVERY-th
event that arrives with no request in flight it sends instead the next of the other queries bars and tools make
(GET_MARKS, GET_BAR_CONFIG and then each bar's config, GET_VERSION,
GET_BINDING_MODES, GET_CONFIG, SYNC, GET_BINDING_STATE, GET_SEATS,
SEND_TICK). sway builds an event
only when some client listens (ipc_has_event_listeners), so without a
subscriber none of that code runs.

It never holds sway up: sway's writes to IPC clients don't block (a
client more than 4 MB behind is dropped, and then this one reconnects and
subscribes again), a message that fails to parse is counted and skipped,
and one over MAX_PARSE bytes is skipped unparsed. Prints "ready" on
stdout once the first subscription is acknowledged. On exit (sway gone,
SIGTERM, or the parent gone) writes its counters to STATS_JSON.

Parsing is strict, as statecheck.loads: a NaN or Infinity (which Python's
json takes, but JSON doesn't) or bytes that aren't UTF-8 are counted
under "invalid_json", by the field holding the constant, "utf8" or
"syntax" (a message that isn't JSON at all, also a parse error), and
each such detail is appended to INVALID_TXT as a line the first time it
is seen, for the instance's state checks (ipc:invalid_json).

Python 3, stdlib only.
"""
import json
import math
import os
import select
import signal
import socket
import struct
import sys
import time

MAGIC = b"i3-ipc"
HDR = struct.Struct("=II")
SUBSCRIBE = 2
EVENTS = ["workspace", "output", "mode", "window", "barconfig_update", "binding",
          "shutdown", "tick", "bar_state_update", "input"]
EVENT_TYPES = {0x80000000: "workspace", 0x80000001: "output", 0x80000002: "mode",
               0x80000003: "window", 0x80000004: "barconfig_update",
               0x80000005: "binding", 0x80000006: "shutdown", 0x80000007: "tick",
               0x80000014: "bar_state_update", 0x80000015: "input"}
# GET_WORKSPACES, GET_TREE, GET_OUTPUTS, GET_INPUTS
FOLLOW = {"workspace": 1, "window": 4, "output": 3, "input": 100, "mode": 12,
          "barconfig_update": 6, "bar_state_update": 6}
GET_BAR_CONFIG = 6
QUERIES = [(5, b""), (6, b""), (7, b""), (8, b""), (9, b""), (11, b""), (12, b""),
           (101, b""), (10, b"wlfz")]
QUERY_EVERY = 4
MAX_BAR_QUERIES = 4
MAX_PARSE = 4 << 20
MAX_RECONNECTS = 20


class NonFinite(ValueError):
    pass


def reject(const):
    raise NonFinite(const)


def nonfinite_keys(o, out):
    stack = [(o, "?")]
    while stack:
        o, key = stack.pop()
        if isinstance(o, float):
            if not math.isfinite(o):
                out.add(key)
        elif isinstance(o, dict):
            stack.extend((v, k) for k, v in o.items())
        elif isinstance(o, list):
            stack.extend((v, key) for v in o)


def msg(t, payload=b""):
    return MAGIC + HDR.pack(len(payload), t) + payload


class Sub:
    def __init__(self, path, invalid_path=None):
        self.path = path
        self.invalid_path = invalid_path
        self.sock = None
        self.inbuf = bytearray()
        self.outbuf = bytearray()
        self.inflight = False
        self.ready_sent = False
        self.queue = []         # requests to send after the one in flight
        self.nev = 0
        self.nquery = 0
        self.st = {"events": {}, "replies": 0, "requests": 0, "queries": 0, "parse_errors": 0,
                   "skipped_big": 0, "reconnects": 0, "subscribed": 0,
                   "subscribe_failed": 0, "bytes": 0, "end": None}

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(2.0)
        try:
            s.connect(self.path)
        except OSError:
            s.close()
            raise
        s.setblocking(False)
        self.sock = s
        self.inbuf.clear()
        self.outbuf[:] = msg(SUBSCRIBE, json.dumps(EVENTS).encode())
        self.inflight = False
        self.queue.clear()

    def send(self, t, payload=b""):
        self.outbuf += msg(t, payload)
        self.inflight = True

    def close(self):
        if self.sock is not None:
            self.sock.close()
            self.sock = None

    def parse(self, body):
        if len(body) > MAX_PARSE:
            self.st["skipped_big"] += 1
            return None
        bad = set()
        try:
            try:
                text = body.decode("utf-8")
            except UnicodeDecodeError:
                bad.add("utf8")
                text = body.decode("utf-8", "replace")
            try:
                v = json.loads(text, parse_constant=reject)
            except NonFinite:
                v = json.loads(text)
                nonfinite_keys(v, bad)
        except ValueError:
            self.st["parse_errors"] += 1
            bad.add("syntax")
            v = None
        except RecursionError:
            self.st["parse_errors"] += 1
            v = None
        if bad:
            self.invalid(bad)
        return v

    def invalid(self, details):
        inv = self.st.setdefault("invalid_json", {})
        new = [d for d in sorted(details) if d not in inv]
        for d in details:
            inv[d] = inv.get(d, 0) + 1
        if new and self.invalid_path:
            try:
                with open(self.invalid_path, "a", encoding="utf-8") as f:
                    f.write("".join(d + "\n" for d in new))
            except OSError:
                pass

    def handle(self, t, body):
        if t & 0x80000000:
            name = EVENT_TYPES.get(t, "unknown")
            ev = self.st["events"]
            ev[name] = ev.get(name, 0) + 1
            self.parse(body)
            if self.inflight:
                return
            self.nev += 1
            if self.nev % QUERY_EVERY == 0:
                t, payload = QUERIES[self.nquery % len(QUERIES)]
                self.nquery += 1
                self.st["queries"] += 1
                self.send(t, payload)
            elif name in FOLLOW:
                self.st["requests"] += 1
                self.send(FOLLOW[name])
            return
        j = self.parse(body)
        if t == SUBSCRIBE:
            if isinstance(j, dict) and j.get("success"):
                self.st["subscribed"] += 1
            else:
                self.st["subscribe_failed"] += 1
            if not self.ready_sent:     # the instance waits for this line
                self.ready_sent = True
                sys.stdout.write("ready\n")
                sys.stdout.flush()
            return
        self.st["replies"] += 1
        self.inflight = False
        if t == GET_BAR_CONFIG and isinstance(j, list):
            # the bar IDs: ask for each bar's config, as swaybar -b ID does
            self.queue += [(GET_BAR_CONFIG, str(b).encode()) for b in j[:MAX_BAR_QUERIES] if b]
        if self.queue:
            self.st["queries"] += 1
            self.send(*self.queue.pop(0))

    def drain(self):
        """Handle every complete message in inbuf; False on a bad header."""
        while len(self.inbuf) >= 14:
            if self.inbuf[:6] != MAGIC:
                self.st["parse_errors"] += 1
                return False
            n, t = HDR.unpack_from(self.inbuf, 6)
            if len(self.inbuf) < 14 + n:
                break
            body = bytes(self.inbuf[14:14 + n])
            del self.inbuf[:14 + n]
            self.handle(t, body)
        return True

    def step(self):
        """One poll; False when the connection is gone."""
        w = [self.sock] if self.outbuf else []
        r, w, _ = select.select([self.sock], w, [], 1.0)
        if w:
            try:
                k = self.sock.send(self.outbuf)
                del self.outbuf[:k]
            except BlockingIOError:
                pass
            except OSError:
                return False
        if r:
            try:
                data = self.sock.recv(1 << 16)
            except BlockingIOError:
                return True
            except OSError:
                return False
            if not data:
                return False
            self.st["bytes"] += len(data)
            self.inbuf += data
            return self.drain()
        return True

    def run(self, ppid):
        self.connect()
        while os.getppid() == ppid:
            if self.step():
                continue
            # sway exited or dropped this client: try again while it lives
            self.close()
            if self.st["reconnects"] >= MAX_RECONNECTS:
                self.st["end"] = "max_reconnects"
                return
            time.sleep(min(1.0, 0.05 * (self.st["reconnects"] + 1)))
            try:
                self.connect()
            except OSError:
                self.st["end"] = "eof"
                return
            self.st["reconnects"] += 1
        self.st["end"] = "parent_gone"


def write_stats(path, st):
    tmp = path + ".tmp"
    try:
        with open(tmp, "w") as f:
            json.dump(st, f)
        os.replace(tmp, path)
    except OSError:
        pass


def main():
    if len(sys.argv) not in (3, 4):
        sys.stderr.write("usage: ipcsub.py SWAYSOCK STATS_JSON [INVALID_TXT]\n")
        return 2
    sub = Sub(sys.argv[1], sys.argv[3] if len(sys.argv) == 4 else None)

    def term(*_):
        sub.st["end"] = "sigterm"
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, term)
    try:
        sub.run(os.getppid())
    except OSError as e:
        sub.st["end"] = "error: %s" % e
    finally:
        sub.close()
        write_stats(sys.argv[2], sub.st)
    return 0


if __name__ == "__main__":
    sys.exit(main())

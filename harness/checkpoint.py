"""Run wlfz-client with --checkpoint, and read a compositor's state checks.

`run_client(argv, env, timeout, on_checkpoint)` runs the client and, each
time a program reaches its checkpoint (all its windows still mapped, the
server synced), calls `on_checkpoint(index)` before letting the client
hang up. The time spent in the callback is not counted against `timeout`.
Returns (exit code or None on timeout, stderr bytes).

`violations(inst, phase)` asks the instance's `state_check(phase)` (a
target hook) and keeps only what is still there after a short wait, so
that a state sway is about to leave anyway (a client hangup it has not
read yet) is not reported.

`client_violations(results, names)` turns what the client itself saw
into violations: its lock_leaks as lock:leak(EVENT), its `xfercheck`
faults as xfer:FAULT, and its silently-accepted invalid enum arguments
as enum:IFACE.REQ.ARG, filtered to those whose check (lock_leak,
xfer_FAULT, invalid_enum) is in `names` (None: all).
"""
import os
import selectors
import subprocess
import time

LINE = b"wlfz-checkpoint\n"
RECHECK_S = 0.3


def client_violations(results, names=None):
    out = set()
    for r in results if isinstance(results, list) else [results]:
        if not isinstance(r, dict):
            continue
        if names is None or "lock_leak" in names:
            out.update("lock:leak(%s)" % e for e in (r.get("lock_leaks") or []))
        x = r.get("xfer")
        for f in (x.get("faults") or []) if isinstance(x, dict) else []:
            if names is None or "xfer_" + f in names:
                out.add("xfer:%s" % f)
        if names is None or "invalid_enum" in names:
            for e in (r.get("enum_accepted") or []):
                if isinstance(e, dict) and e.get("iface") and e.get("request") and e.get("arg"):
                    out.add("enum:%s.%s.%s" % (e["iface"], e["request"], e["arg"]))
    return sorted(out)


def client_enum_details(results):
    """Map 'enum:IFACE.REQ.ARG' -> first enum_accepted record from client results."""
    out = {}
    for r in results if isinstance(results, list) else [results]:
        if not isinstance(r, dict):
            continue
        for e in (r.get("enum_accepted") or []):
            if isinstance(e, dict) and e.get("iface") and e.get("request") and e.get("arg"):
                k = "enum:%s.%s.%s" % (e["iface"], e["request"], e["arg"])
                out.setdefault(k, dict(e))
    return out


_KNOWN_IPC_ENUM_STRS = {
    "content_type": {"none", "photo", "video", "game"},
    "border": {"none", "normal", "pixel", "csd"},
    "transform": {"normal", "90", "180", "270", "flipped", "flipped-90", "flipped-180", "flipped-270"},
    "orientation": {"none", "horizontal", "vertical"},
    "layout": {"none", "splith", "splitv", "stacked", "tabbed", "output", "dockarea"},
}


def enum_surfaced(snap, detail):
    """Check whether an accepted invalid enum value surfaced in a compositor
    state snapshot (e.g. sway IPC GET_TREE / GET_WORKSPACES / GET_SEATS).
    Returns a sorted list of matching 'path=value' strings (empty if not seen)."""
    if not snap or not isinstance(detail, dict):
        return []
    val = detail.get("value")
    arg = str(detail.get("arg") or "")
    hits = []
    stack = [(snap, "")]
    while stack:
        obj, path = stack.pop()
        if isinstance(obj, dict):
            for k, v in obj.items():
                p = "%s.%s" % (path, k) if path else str(k)
                if k in _KNOWN_IPC_ENUM_STRS and v is not None:
                    if isinstance(v, str) and v not in _KNOWN_IPC_ENUM_STRS[k]:
                        hits.append("%s=%r" % (p, v))
                    elif isinstance(v, int) and not isinstance(v, bool) and v == val:
                        hits.append("%s=%d" % (p, v))
                elif isinstance(v, int) and not isinstance(v, bool) and v == val and (
                    (arg and arg in k) or (isinstance(val, int) and val >= 10000 and k not in ("id", "pid", "window"))
                ):
                    hits.append("%s=%d" % (p, v))
                elif isinstance(v, (dict, list)):
                    stack.append((v, p))
        elif isinstance(obj, list):
            for idx, item in enumerate(obj):
                if isinstance(item, (dict, list)):
                    stack.append((item, "%s[%d]" % (path, idx)))
    return sorted(set(hits))[:16]


def run_client(argv, env, timeout, on_checkpoint, keep_stderr=False):
    proc = subprocess.Popen(list(argv) + [], env=env, stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE if keep_stderr else subprocess.DEVNULL)
    sel = selectors.DefaultSelector()
    sel.register(proc.stdout, selectors.EVENT_READ, "out")
    if keep_stderr:
        sel.register(proc.stderr, selectors.EVENT_READ, "err")
    buf, err = b"", []
    left = timeout
    n = 0
    timed_out = False
    try:
        while sel.get_map():
            if left <= 0:
                timed_out = True
                break
            t0 = time.monotonic()
            ev = sel.select(timeout=left)
            left -= time.monotonic() - t0
            for key, _m in ev:
                data = os.read(key.fileobj.fileno(), 65536)
                if not data:
                    sel.unregister(key.fileobj)
                    continue
                if key.data == "err":
                    err.append(data)
                    continue
                buf += data
                while LINE in buf:
                    buf = buf.split(LINE, 1)[1]
                    reply = b"\n"
                    try:
                        ret = on_checkpoint(n)
                        if isinstance(ret, str) and ret:
                            reply = (ret.strip() + "\n").encode()
                    finally:
                        n += 1
                        try:
                            proc.stdin.write(reply)
                            proc.stdin.flush()
                        except (BrokenPipeError, OSError):
                            pass
        if not timed_out:
            try:
                proc.wait(max(0.1, left))
            except subprocess.TimeoutExpired:
                timed_out = True
    finally:
        sel.close()
        if proc.poll() is None:     # timed out, or the callback raised
            proc.kill()
            proc.wait()
        for f in (proc.stdin, proc.stdout, proc.stderr):
            try:
                if f:
                    f.close()
            except OSError:
                pass
    return (None if timed_out else proc.returncode), b"".join(err)


def violations(inst, phase, checks=None, recheck=RECHECK_S, ignore=None):
    """Violations of the instance's state checks (`checks`: the target's
    names, None for its default set) that persist over `recheck` seconds;
    [] when the instance has no checks. Violations already in `ignore`
    don't trigger the recheck sleep on their own: if every violation seen
    on the first check is in `ignore`, return them immediately."""
    fn = getattr(inst, "state_check", None)
    if fn is None:
        return []
    v = fn(phase, checks)
    if not v:
        return []
    if ignore and not (set(v) - set(ignore)):
        return sorted(v)
    time.sleep(recheck)
    return sorted(set(v) & set(fn(phase, checks)))

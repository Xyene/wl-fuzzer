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
faults as xfer:FAULT, those whose check (lock_leak, xfer_FAULT) is in
`names` (None: all).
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
    return sorted(out)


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


def violations(inst, phase, checks=None, recheck=RECHECK_S):
    """Violations of the instance's state checks (`checks`: the target's
    names, None for its default set) that persist over `recheck` seconds;
    [] when the instance has no checks."""
    fn = getattr(inst, "state_check", None)
    if fn is None:
        return []
    v = fn(phase, checks)
    if not v:
        return []
    time.sleep(recheck)
    return sorted(set(v) & set(fn(phase, checks)))

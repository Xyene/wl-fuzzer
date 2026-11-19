"""Backends: something that boots a compositor, exposes coverage, runs a
client, and classifies crashes.  Two implementations:

  InstanceBackend -> a harness.instance.Instance (from the target) + the
                     wlfz-client subprocess
  MockBackend     -> pure-Python, no compositor; coverage derived from ops; crashes on
                   the planted P1/P2 patterns; hangs with a stack on
                   WLFZ_MOCK_HANG<n>, and times the client out (no stack)
                   on "wait N" with N > 1000; reports states to
                   --state-feedback on WLFZ_MOCK_STATE_<WORD> (a new random
                   one every run on WLFZ_MOCK_STATE_FLAKY).  Used for unit
                   tests + CI of the engine loop without any of the other
                   components.

All expose the same surface the worker uses:
    bk.start(); bk.env(); bk.cov_reset(); bk.cov_read()->bytes
    bk.settle()->str; bk.status()->dict|None; bk.stop()
    bk.run_client(program_paths, result_path, timeout, env=None)
        -> (rc, [result dicts]); env: extra client environment
    bk.ubsan_scan() -> [site dicts]   (new non-fatal UBSan reports since last call)
    bk.run_client(..., on_checkpoint=f): f(i) runs when program i reaches its
        checkpoint (windows still mapped), before the client hangs up
    bk.state_check(phase, checks) -> [violation strings]; bk.last_state()
    bk.cov_restore(bytes); bk.stop(collect_exit=True) -> exit status or None
"""
from __future__ import annotations

import json
import os
import random
import subprocess
import sys
import time

from cov import MAP_SIZE, ZERO
from harness import checkpoint

MOCK_STATE_ENV = "WLFZ_STATE_OUT"


def mock_state_features(path, prog=None):
    """The mock's state_features: lines "OP<TAB>WORD" -> features
    {"mock:WORD"}, and the same set as one signature."""
    try:
        with open(path) as f:
            feats = {"mock:" + ln.split("\t", 1)[1].strip() for ln in f if "\t" in ln}
    except OSError:
        return set(), set()
    return feats, ({"|".join(sorted(feats))} if feats else set())


# --------------------------------------------------------------------------
# Mock backend
# --------------------------------------------------------------------------

class MockInstance:
    """Deterministic fake compositor for engine unit tests."""

    def __init__(self, worker_id=0, build="mock", coverage=True, seed=0):
        self.worker_id = worker_id
        self.build = build
        self._map = bytearray(MAP_SIZE)
        self._status = None
        self._dead = False
        self._state = {"checkpoint": set(), "post": set()}
        self._exit = None
        self._rt = os.environ.get("TMPDIR", "/tmp")
        self.rng = random.Random(seed)

    # lifecycle
    def start(self, timeout=10):
        self._status = None
        self._dead = False
        self._hung = False
        self._map = bytearray(MAP_SIZE)
        self._ub_pending = []
        self._ub_seen = set()      # like libubsan: one report per location per boot
        # WLFZ_MOCK_STATE<n> (not WLFZ_MOCK_STATE_<WORD>, a state-feedback
        # feature): a state violation that stays (like a leaked
        # workspace); WLFZ_MOCK_CPSTATE<n>: one only while the program's
        # windows are up; WLFZ_MOCK_EXIT<n>: an ASan report at exit
        self._state = {"checkpoint": set(), "post": set()}
        self._exit = None

    def state_check(self, phase, checks=None):
        if checks == "none":
            return []
        v = set(self._state["post"])
        if phase == "checkpoint":
            v |= self._state["checkpoint"]
        return sorted(v)

    def exit_status(self):
        if self._exit is None:
            return None
        return {"kind": "asan", "exit_code": 1, "signal": None, "at_exit": True,
                "summary": "heap-use-after-free in mock_teardown%s" % self._exit,
                "stack_sig": "mock_teardown%s|main" % self._exit,
                "report": "ERROR: AddressSanitizer: heap-use-after-free", "log_tail": ""}

    def ubsan_scan(self, final=None):
        out, self._ub_pending = getattr(self, "_ub_pending", []), []
        return out

    def env(self):
        return {"WAYLAND_DISPLAY": "mock-0", "XDG_RUNTIME_DIR": self._rt}

    def cov_reset(self):
        self._map = bytearray(MAP_SIZE)

    def cov_read(self):
        return bytes(self._map)

    def settle(self, timeout=2.0):
        if self._dead:
            return "dead"
        if self._hung:
            return "hang"
        return "ok"

    def status(self):
        return self._status

    def stop(self):
        self._dead = True

    # the "client": interpret programs, synthesize coverage + crashes
    def run_client(self, program_paths, result_path, timeout=8, on_checkpoint=None,
                   env=None):
        results = []
        rc = 0
        state_out = (env or {}).get(MOCK_STATE_ENV)
        for i, p in enumerate(program_paths):
            with open(p) as f:
                text = f.read()
            if state_out:
                self._states(text, state_out)
            res, flagged = self._interpret(text, os.path.basename(p))
            results.append(res)
            if on_checkpoint is not None and not flagged:
                on_checkpoint(i)
            self._state["checkpoint"] = set()
            if flagged == "p1":
                self._status = {
                    "kind": "asan", "exit_code": None, "signal": 6,
                    "summary": "heap-buffer-overflow in title_set",
                    "stack_sig": "handle_set_title|title_store|memcpy",
                    "report": "SUMMARY: AddressSanitizer: heap-buffer-overflow WLFZ_PLANTED_P1",
                    "log_tail": "set_title WLFZ_PLANTED_P1"}
                self._dead = True
                rc = 4
            elif flagged == "p2":
                self._status = {
                    "kind": "signal", "exit_code": None, "signal": 11,
                    "summary": "NULL deref after set_buffer_scale(7)+commit",
                    "stack_sig": "surface_commit|buffer_scale_apply|wlr_surface",
                    "report": "SIGSEGV buffer scale 7",
                    "log_tail": "set_buffer_scale 7 / commit"}
                self._dead = True
                rc = 4
            elif flagged == "hang":
                res["timeout"] = True
                rc = 5
            elif flagged and flagged.startswith("mockhang"):
                # a hung compositor whose probe found it stuck in mock_spin<n>
                n = flagged[len("mockhang"):]
                frames = [("mock_spin%s" % n, "mock/spin.c:%s" % (n or 0)),
                          ("mock_dispatch", "mock/main.c:20"), ("main", "mock/main.c:30")]
                self._status = {
                    "kind": "hang", "exit_code": None, "signal": 9,
                    "summary": "no reply within settle timeout",
                    "stack_sig": "|".join(f for f, _l in frames),
                    "report": "", "log_tail": "",
                    "hang": {"source": "mock", "samples": 3, "type": "loop", "cpu": 1.0,
                             "frames": ["%s %s" % f for f in frames]},
                    "hang_stacks": "".join("#%d  %s () at %s\n" % (i, f, l)
                                           for i, (f, l) in enumerate(frames))}
                self._hung = True
                res["timeout"] = True
                rc = 5
                break
        if result_path:
            with open(result_path, "w") as f:
                for r in results:
                    f.write(json.dumps(r) + "\n")
        return rc, results

    def _states(self, text, path):
        """State WORD.N for each WLFZ_MOCK_STATE_WORD, N = op count mod 5
        (so that mutations reach new states)."""
        import re as _re
        nops = sum(1 for ln in text.splitlines() if ln.strip() and not ln.startswith("#"))
        with open(path, "a") as f:
            for i, w in enumerate(_re.findall(r"WLFZ_MOCK_STATE_(\w+)", text)):
                if w == "FLAKY":
                    w = "flaky%d" % self.rng.randrange(1 << 30)
                f.write("%d\t%s.%d\n" % (i, w, nops % 5))

    def _interpret(self, text, name):
        import re as _re
        import zlib as _zlib
        ops = 0
        executed = 0
        flagged = None
        state_title = None
        lock_leaks = []
        xfer = []
        enum_acc = []
        scale = {}
        role = set()
        # Optional build gate for --build-mix tests: when a program contains
        # WLFZ_MOCK_BUILD_<NAME>, mock crashes/hangs/UBSan/state violations
        # trigger only on matching build names.
        only_builds = _re.findall(r"WLFZ_MOCK_BUILD_([A-Za-z0-9._-]+)", text)
        build_allows = (not only_builds) or (self.build in only_builds)
        salt = "" if not self.build or self.build == "mock" else (str(self.build) + ":")
        for ln in text.splitlines():
            s = ln.strip()
            if not s or s.startswith("#"):
                continue
            ops += 1
            executed += 1
            # synthesize coverage: hash each op token into the map
            for tok in s.split():
                if salt:
                    h = _zlib.crc32((salt + tok).encode()) % MAP_SIZE
                else:
                    h = (hash(tok) & 0x7fffffff) % MAP_SIZE
                if self._map[h] < 255:
                    self._map[h] += 1
            parts = s.split()
            k = parts[0]
            # P1: set_title WLFZ_PLANTED_P1
            if build_allows and k == "req" and len(parts) >= 3 and parts[1].endswith(".set_title"):
                if "WLFZ_PLANTED_P1" in s:
                    flagged = "p1"
            # track toplevel role creation
            if k == "req" and len(parts) >= 1 and "get_toplevel" in parts[1]:
                # host surface name is downstream; approximate: mark any surface role
                role.add("surface")
            # P2: set_buffer_scale 7 then commit on a role'd surface
            if k == "req" and ".set_buffer_scale" in parts[1]:
                obj = parts[1].split(".")[0]
                for t in parts[2:]:
                    if t in ("i:7", "u:7"):
                        scale[obj] = 7
            if build_allows and k == "req" and ".commit" in parts[1]:
                obj = parts[1].split(".")[0]
                if scale.get(obj) == 7 and role:
                    flagged = "p2"
            # mock non-fatal UBSan site: any WLFZ_MOCK_UBSAN<n> string
            if build_allows and "WLFZ_MOCK_UBSAN" in s:
                mm = _re.search(r"WLFZ_MOCK_UBSAN(\d*)", s)
                loc = "mock/mock.c:%s:1" % (mm.group(1) or "0")
                seen = getattr(self, "_ub_seen", set())
                if loc not in seen:
                    seen.add(loc)
                    self._ub_seen = seen
                    import hashlib as _h
                    getattr(self, "_ub_pending", []).append({
                        "key": _h.sha1(("%s|mock overflow" % loc).encode()).hexdigest()[:12],
                        "loc": loc, "type": "mock overflow",
                        "summary": "UBSan: mock overflow", "stack_sig": "mock_ubsan|main",
                        "report": loc + ": runtime error: mock overflow"})
            # WLFZ_MOCK_LOCK<n>: the client saw input to it during another
            # client's session lock (lock_leaks)
            if build_allows and "WLFZ_MOCK_LOCK" in s:
                for n in _re.findall(r"WLFZ_MOCK_LOCK(\d*)", s):
                    lock_leaks.append("wl_keyboard.key%s" % n)
            # WLFZ_MOCK_XFER_<fault>: the client's xfercheck found it
            if build_allows and "WLFZ_MOCK_XFER_" in s:
                xfer += [f for f in _re.findall(r"WLFZ_MOCK_XFER_([a-z_]+)", s) if f not in xfer]
            # WLFZ_MOCK_ENUM_<iface>__<req>__<arg>: invalid enum accepted without disconnect
            if build_allows and "WLFZ_MOCK_ENUM_" in s:
                for i_n, r_n, a_n in _re.findall(r"WLFZ_MOCK_ENUM_([a-z0-9_]+)__([a-z0-9_]+)__([a-z0-9_]+)", s):
                    enum_acc.append({"iface": i_n, "request": r_n, "arg": a_n,
                                     "value": 99, "version": 1, "op_index": ops})
            if build_allows and ("WLFZ_MOCK_STATE" in s or "WLFZ_MOCK_CPSTATE" in s or "WLFZ_MOCK_EXIT" in s):
                for kind, n in _re.findall(r"WLFZ_MOCK_(STATE|CPSTATE|EXIT)(\d*)(?!\w)", s):
                    if kind == "EXIT":
                        self._exit = n
                    else:
                        self._state["post" if kind == "STATE" else "checkpoint"].add(
                            "tree:mock%s(%s)" % (n, kind.lower()))
            if build_allows and "WLFZ_MOCK_HANG" in s:
                flagged = "mockhang" + _re.search(r"WLFZ_MOCK_HANG(\d*)", s).group(1)
            if build_allows and k == "wait" and len(parts) >= 2:
                try:
                    if int(parts[1]) > 1000:
                        flagged = "hang"
                except ValueError:
                    pass
        res = {"program": name, "ops_total": ops, "ops_executed": executed,
               "skipped": [], "degraded": [], "protocol_errors": [],
               "events_received": executed * 2, "timeout": flagged == "hang",
               "connect_failed": False, "elapsed_ms": 1, "lock_leaks": lock_leaks,
               "enum_accepted": enum_acc}
        if xfer:
            res["xfer"] = {"pipes": 1, "faults": xfer}
        return res, flagged


class MockBackend:
    def __init__(self, worker_id=0, build="mock", coverage=True, seed=0):
        self.inst = MockInstance(worker_id, build, coverage, seed)
        self.coverage = coverage

    def start(self, timeout=10): self.inst.start(timeout)
    def env(self): return self.inst.env()
    def cov_reset(self): self.inst.cov_reset()
    def cov_read(self): return self.inst.cov_read()
    def cov_restore(self, data): self.inst._map = bytearray(data)
    def settle(self, timeout=2.0): return self.inst.settle(timeout)
    def status(self): return self.inst.status()
    def needs_restart(self): return False
    def ubsan_scan(self, final=None): return self.inst.ubsan_scan(final)
    def state_check(self, phase, checks=None, ignore=None): return self.inst.state_check(phase, checks)
    def checkpoint_cmd(self): return ""
    def client_state_check(self, results, checks=None): return []
    def last_state(self): return {"mock": sorted(self.inst._state["post"])}

    def stop(self, collect_exit=False):
        alive = not self.inst._dead and self.inst._status is None
        self.inst.stop()
        return self.inst.exit_status() if collect_exit and alive else None

    def run_client(self, paths, result_path, timeout=8, on_checkpoint=None, env=None):
        return self.inst.run_client(paths, result_path, timeout, on_checkpoint, env=env)


# --------------------------------------------------------------------------
# Real backend
# --------------------------------------------------------------------------

class InstanceBackend:
    """Wraps a harness.instance.Instance + the wlfz-client subprocess.

    `client_bin` is the path to wlfz-client; `target` the target name the
    client must have been built for (its results report it).
    """

    def __init__(self, instance, client_bin, coverage=True, target=None):
        self.inst = instance
        self.client_bin = client_bin
        self.coverage = coverage
        self.target = target
        self._before_done = False
        # a replay (any run but the fuzzing loop's first run of a
        # program): the instance's before_client hook may wait so that
        # the program runs as it did while fuzzing
        self.replay = True

    def _before_program(self):
        """The instance's before_program hook (if it has one), once per
        program and before its coverage map is cleared."""
        if self._before_done:
            return
        self._before_done = True
        fn = getattr(self.inst, "before_program", None)
        if fn:
            fn()

    def start(self, timeout=10):
        self.inst.start(timeout=timeout)

    def env(self):
        return self.inst.env()

    def cov_reset(self):
        self._before_program()
        if self.coverage and hasattr(self.inst, "cov_reset"):
            self.inst.cov_reset()

    def cov_read(self):
        if self.coverage and hasattr(self.inst, "cov_read"):
            return self.inst.cov_read()
        return ZERO

    def cov_restore(self, data):
        if self.coverage and hasattr(self.inst, "cov_restore"):
            self.inst.cov_restore(data)

    def settle(self, timeout=2.0):
        return self.inst.settle(timeout=timeout)

    def status(self):
        return self.inst.status()

    def needs_restart(self):
        """The instance asks to be rebooted (not a finding), e.g. sway's
        Xwayland did not come back after a program killed it."""
        return bool(getattr(self.inst, "needs_restart", False))

    def state_check(self, phase, checks=None, ignore=None):
        """Persisting state violations (harness/checkpoint.py), [] if the
        target has no state checks."""
        try:
            return checkpoint.violations(self.inst, phase, checks, ignore=ignore)
        except Exception:
            return []

    def checkpoint_cmd(self):
        fn = getattr(self.inst, "checkpoint_cmd", None)
        return fn() if fn else ""

    def client_state_check(self, results, checks=None):
        fn = getattr(self.inst, "client_state_check", None)
        if fn is None:
            return []
        try:
            return fn(results, checks)
        except Exception:
            return []

    def last_state(self):
        return getattr(self.inst, "last_state", None)

    def stop(self, collect_exit=False):
        """Stop the compositor; with collect_exit, return the classified
        ASan report it wrote while exiting (or None)."""
        self.inst.collect_exit = collect_exit
        try:
            self.inst.stop()
        except Exception:
            pass
        return self.inst.exit_status if collect_exit else None

    def ubsan_scan(self, final=None):
        fn = getattr(self.inst, "ubsan_scan", None)
        if fn is None:
            return []
        try:
            return fn(final)
        except Exception:
            return []

    def run_client(self, paths, result_path, timeout=8, on_checkpoint=None, env=None):
        # an instance with program hooks runs each program in its own client,
        # as the fuzzing loop does, so the hooks also run between them
        if len(paths) > 1 and hasattr(self.inst, "before_program"):
            rc, results = 0, []
            for i, p in enumerate(paths):
                try:
                    os.unlink(result_path)
                except OSError:
                    pass
                rc, r = self.run_client([p], result_path, timeout, on_checkpoint, env)
                results += r
                if rc == 5 or (i + 1 < len(paths) and self.settle() in ("dead", "hang")):
                    break
            return rc, results
        self._before_program()
        self._before_done = False
        fn = getattr(self.inst, "before_client", None)
        if fn:
            fn(paths, replay=self.replay)
        extra = env
        env = dict(os.environ)
        env.update(self.inst.env())
        env.update(extra or {})
        # the client must never write into the compositor's coverage map
        env.pop("FUZZ_COV_SHM", None)
        cmd = [self.client_bin, "--result", result_path] + list(paths)
        rc = 4
        try:
            if on_checkpoint is not None:
                cmd.insert(1, "--checkpoint")
                rc, _ = checkpoint.run_client(cmd, env, timeout, on_checkpoint)
                rc = 5 if rc is None else rc
            else:
                proc = subprocess.run(cmd, env=env, timeout=timeout,
                                      stdout=subprocess.DEVNULL,
                                      stderr=subprocess.DEVNULL)
                rc = proc.returncode
        except subprocess.TimeoutExpired:
            rc = 5
        except FileNotFoundError:
            rc = 4
        fn = getattr(self.inst, "program_done", None)
        if fn:
            fn(paths)
        results = []
        try:
            with open(result_path) as f:
                for line in f:
                    line = line.strip()
                    if line:
                        try:
                            results.append(json.loads(line))
                        except json.JSONDecodeError:
                            pass
        except FileNotFoundError:
            pass
        for r in results:
            got = r.get("target")
            if self.target and got and got != self.target:
                raise RuntimeError("%s was built for target %r, not %r "
                                   "(make -C client TARGET=%s)"
                                   % (self.client_bin, got, self.target, self.target))
        return rc, results

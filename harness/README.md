# Harness

Boots one compositor per worker, collects coverage from it, and classifies
how it died. Python 3, stdlib only. Nothing here knows a particular
compositor: that is a target's job (`targets/<name>/`, see "Writing a
target" below).

## Choosing a compositor (`targetspec.py`)

Every tool (the engine, `repro.py`, `launch.py`, `repro_c/verify.py`, the seed
validator, the client self-fuzzer) takes the same arguments:

```
--target NAME        targets/NAME (default $WLFZ_TARGET, else none)
--build VARIANT      a build variant the target knows
--root PREFIX        an installed compositor prefix, instead of --build
--compositor CMD     run CMD with the generic launcher (CommandInstance)
--client PATH        wlfz-client (default client/build/wlfz-client)
```

## Instance API (`instance.py`)

```python
from harness.targetspec import TargetSpec
inst = TargetSpec(target="sway", build="asan").instance(worker_id=0, coverage=True)
inst.start(timeout=10)   # private dir in /tmp: run/ (XDG_RUNTIME_DIR, 0700), log, asan.<pid>
inst.env()               # client env: WAYLAND_DISPLAY, XDG_RUNTIME_DIR (+ the target's)
inst.cov_reset(); ...; m = inst.cov_read()   # 256 KiB (all zero without instrumentation)
inst.settle(timeout=2.0) # "ok" | "hang" | "dead"
inst.status()            # None or dict (below); cached once non-None
inst.stop()              # SIGTERM pgrp, SIGKILL after 5 s, removes dir + shm
```

Extras: `inst.pid`, `inst.alive()`, `inst.rss_kb()`, `inst.startup_s`,
`inst.dir`; kwargs `keep_dir=True`, `ubsan_halt=False`, `extra_env={...}`,
`debug_log=True`, `sanitized=False`, `base_dir=...`. Also usable as a
context manager.

Coverage: an instrumented compositor links `coverage/build/libcov_shim.so`
(`make -C coverage`), which implements `__sanitizer_cov_trace_pc` and writes
an AFL-style 256 KiB edge-hitcount map into POSIX shm `$FUZZ_COV_SHM`. PCs are
hashed relative to their module's load base, so edge ids are stable across
restarts despite ASLR. The harness creates the shm per instance and puts
`coverage/build` on `LD_LIBRARY_PATH`.

Sanitizer options (when `sanitized`):
```
ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:halt_on_error=1:symbolize=1:
  allocator_may_return_null=1:malloc_limit_mb=1024:hard_rss_limit_mb=1536:
  handle_abort=1:disable_coredump=1:detect_odr_violation=0:log_path=<dir>/asan
UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1:log_path=<dir>/asan:abort_on_error=1
  [:suppressions=harness/ubsan.supp if that file exists]
```
- `detect_odr_violation=0`: libwayland-client and -server both contain
  `wayland-protocol.c` (`wl_fixes_interface` etc.); a compositor linking both
  aborts at start-up with an odr-violation otherwise.
- `handle_abort=1`: `assert()`/`abort()` and the hang probe get a stack trace.

### status() classification (`classify.py`)

`{"kind", "exit_code", "signal", "summary", "stack_sig", "report", "log_tail"}`.
`report` = sanitizer log file(s); `log_tail` = last 8 KiB of the compositor's
stderr. Precedence: `hang` (settle timed out) > `asan` (any
`ERROR: AddressSanitizer` except ABRT; incl. SEGV, rss-limit) > `ubsan`
(`runtime error:`) > `assert` (ASan ABRT report, `Assertion ... failed`, a
target abort pattern, or SIGABRT) > `signal` > `exit`. For a hang the harness
sends SIGABRT to the main thread (tgkill) so ASan prints where it is stuck
(unsanitized: `gdb -batch -p PID -ex bt`), then SIGKILLs it.

`stack_sig` = the first 3 frames of the first stack that are the compositor's
own code, with `.isra/.constprop/.part/.cold` suffixes stripped; fallback:
top 3 non-sanitizer frames, else `"<kind>:<summary prefix>"`. "Own code" is
the target's `Rules.ours` regex over frame locations (default: any location
not in libc, the sanitizers, libwayland, libxkbcommon, libdrm or pixman).

### Non-fatal UBSan (`ubsan_halt=False`; engine `--ubsan-nonfatal`)

- UBSan reports go to the compositor's **stderr (its log)**, not the
  `log_path` file, in both halting and non-halting mode (GCC 14 libubsan);
  only ASan reports land in `asan.<pid>`. libubsan reports each source
  location at most once per process.
- `status()` with `ubsan_halt=False` classifies with `ubsan_fatal=False`:
  recoverable UBSan blocks are removed before kind/summary/stack_sig are
  derived, so the FATAL error wins (ASan report, assert/ABRT, signal, exit).
  Unrecoverable checks (unreachable, missing return) are still `ubsan`. A
  live compositor is never a crash.
- `inst.ubsan_scan(final=None) -> [{"key","loc","type","summary","stack_sig","report"}]`:
  new reports since the previous call on this boot, O(new bytes). A report
  not yet terminated is held back unless the compositor is dead or
  `final=True`. `key` = sha1("file:line:col|message type")[:12].

## Tools

- **`repro.py`** `[spec] [--json OUT] [--ubsan-nonfatal] [--trace] [--keep-dir] P1.wlfz ...`:
  fresh compositor, then `wlfz-client --result F PROG` per program in order,
  settle after each, stop at the first non-ok settle. Prints
  `{"crashed", "status", "client": [...], "target", "ubsan_nonfatal"}`.
  Exit 0 = clean, 1 = crash/hang, 2 = usage / boot failure. Crash
  directories written by the engine contain a `run.sh` that calls it.
- **`launch.py`** `[spec] -- COMMAND...`: runs COMMAND with a private
  compositor's client env and `WLFZ_COMPOSITOR_PID`; reports the
  compositor's status if it died. `client/test.sh` runs under it.
- **`testclient/`** (`make -C harness/testclient`): a standalone xdg toplevel
  client for harness tests (not the wlfz language):
  `wlfz-testclient [--result F] KEY=VALUE...` with `title_pre=`, `scale=N`,
  `map=0|1`, `title_post=`, `hold_ms=`.

## Writing a target

A target is `targets/<name>/` with:

1. **`target.mk`** for the client build: `TARGET_SRCS` (a C file
   implementing `client/src/target.h`: the ctl policy and transport, or
   just "unsupported" like `targets/none/ctl.c`), and optionally
   `TARGET_XML` (extra protocol XMLs) and `TARGET_GLOBALS` (a file of the
   globals the compositor advertises: `gen_protocols.py --live
   --write-globals FILE` under `launch.py` writes one).
2. **`__init__.py`** for the Python side: an `Instance` subclass of
   `harness.instance.Instance` that implements `argv()` and, as needed,
   `setup(env)` (config files, environment), `lib_path()`, `ready()` and
   `probe()` (the defaults wait for a `wayland-N` socket and use a
   `wl_display.sync` round trip), and `rules` (`classify.Rules`); plus
   optionally `CTL_POLICY`, `ctl_samples()` and `ctl_gen(rng)` for the
   mutator, and `CTL_ENV` (the variable the ctl transport reads, for C
   reproducers).

A compositor that needs no setup and no ctl can be fuzzed without a target
package: `--target none --compositor "CMD ARGS"` boots it with
`CommandInstance` and the default readiness and liveness checks.

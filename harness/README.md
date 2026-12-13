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
--variant V          an instance variant the target knows (sway: config
                     profiles); passed to the target's Instance(variant=V)
```

## Instance API (`instance.py`)

```python
from harness.targetspec import TargetSpec
inst = TargetSpec(target="sway", build="asan").instance(worker_id=0, coverage=True)
inst.start(timeout=10)   # private dir in /tmp: run/ (XDG_RUNTIME_DIR, 0700), log, asan.<pid>
inst.env()               # client env: WAYLAND_DISPLAY, XDG_RUNTIME_DIR (+ the target's)
inst.cov_reset(); ...; m = inst.cov_read()   # 1 MiB (all zero without instrumentation)
inst.settle(timeout=2.0) # "ok" | "hang" | "dead"
inst.status()            # None or dict (below); cached once non-None
inst.stop()              # SIGTERM pgrp, SIGKILL after 5 s, removes dir + shm
inst.exit_status         # with inst.collect_exit = True: the classified ASan
                         # report written while exiting after stop(), or None
inst.state_check(phase, checks)  # target hook (optional): violated state
                         # invariants, phase "checkpoint" or "post"
```

Extras: `inst.pid`, `inst.alive()`, `inst.rss_kb()`, `inst.startup_s`,
`inst.dir`; kwargs `keep_dir=True`, `ubsan_halt=False`, `extra_env={...}`,
`debug_log=True`, `sanitized=False`, `base_dir=...`. Also usable as a
context manager.

Coverage: an instrumented compositor links `coverage/build/libcov_shim.so`
(`make -C coverage`), which implements `__sanitizer_cov_trace_pc` and writes
an AFL-style 1 MiB edge-hitcount map into POSIX shm `$FUZZ_COV_SHM`. PCs are
hashed relative to their module's load base, so edge ids are stable across
restarts despite ASLR. The harness creates the shm per instance and puts
`coverage/build` on `LD_LIBRARY_PATH`. `Instance.start()` verifies the
runtime directory fits inside Unix `sun_path` (falling back to `/tmp` if
`base_dir` is too deep) and raises `BootCrash(StartError)` when a
compositor crashes during startup.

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
`ERROR: AddressSanitizer` except ABRT; incl. SEGV, rss-limit) > `leak`
(`ERROR: LeakSanitizer`, filtered to compositor/wlroots direct leaks) > `ubsan`
(`runtime error:`) > `assert` (ASan ABRT report, `Assertion ... failed`, a
target abort pattern, or SIGABRT) > `signal` > `exit`. For heap-use-after-free
reports, `classify` also extracts `freed_sig`, `alloc_sig`, and `uaf_key`
(`stack_sig||freed_sig`) so distinct UAFs crashing in a shared helper land
in separate buckets. A hang is captured
before the compositor is killed (see "Hangs" below).

`stack_sig` = the first 3 frames of the first stack that are the compositor's
own code, with `.isra/.constprop/.part/.cold` suffixes stripped; fallback:
top 3 non-sanitizer frames, else `"<kind>:<summary prefix>"`. "Own code" is
the target's `Rules.ours` regex over frame locations (default: any location
not in libc, the sanitizers, libwayland, libxkbcommon, libdrm or pixman).

### Hangs

`settle()` says `hang` when the liveness probe gets no answer in time and
the process does not exit within 3 s more. The first `status()` call then
captures where the compositor is stuck, and SIGKILLs it:

1. `/proc/PID/stat` twice, 0.25 s apart: the process state and its CPU use
   (no ptrace needed).
2. If `gdb` is on `PATH`: one `gdb -batch` session takes 3 samples of
   `thread apply all bt` (attach, bt, detach, 0.3 s running, re-attach;
   symbols load once), bounded by 30 s. About 1.5-4 s on the sway asan
   build. The raw output, one `@@wlfz-hang-sample N` line per sample, is
   the status's `hang_stacks` and `<dir>/hang-stacks.txt`.
3. Only if gdb is missing or gave no stack, and the build is sanitized:
   SIGABRT to the main thread (tgkill), so ASan (`handle_abort=1`) prints
   one stack.

`stack_sig` of a hang comes only from that capture, never from an earlier
report in the log, and uses the crash rule above on the **hot path**: the
main thread's frames (LWP == pid) shared by at least 60% of the samples,
followed from `main` inwards. A loop spends its time in different callees
from sample to sample; the hot path ends in the loop (and in a callee only
if most samples are in it), so one stuck place gives one sig. Requiring
all samples instead splits the `xdg_popup_grab_end` loop of the sway
campaign into two sigs; any single sample does too (see
`targets/sway/tests/test_hang_classify.py`).

`status()["hang"]`: `source` (`gdb`, `sigabrt` or null), `samples`,
`frames` (the hot path), `proc_state`, `cpu` (CPU seconds per second),
`gdb`, `gdb_s`, `shallow` (no frame of the compositor's own code inside
the innermost `Rules.idle_funcs` frame, default `wl_event_loop_dispatch`
and `wl_display_run`), and `type`:

| type | meaning | stack_sig |
|---|---|---|
| `loop` | CPU busy, same code in the samples | hot path |
| `blocked` | no CPU, same code (deadlock, blocking call) | hot path |
| `stopped` | process state T (SIGSTOP, a tracer) | hot path, e.g. `server_run\|main` |
| `idle` | in the event loop, no CPU, not answering | hot path, e.g. `server_run\|main` |
| `busy` | CPU busy, samples share only the event loop: slow, not stuck | `hang:<summary>` |
| `unknown` | no stack | `hang:<summary>` |

`classify.hang_stack_sig(status)` returns the sig of a hang that has a
stack, else None (the `hang:` fallback).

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

- **`repro.py`** `[spec] [--json OUT] [--ubsan-nonfatal] [--state-checks CHECKS]
  [--exit-report] [--trace] [--keep-dir] P1.wlfz ...`:
  fresh compositor, then `wlfz-client --result F PROG` per program in order,
  settle after each, stop at the first non-ok settle. Prints
  `{"crashed", "status", "client": [...], "target", "ubsan_nonfatal"}`.
  Exit 0 = clean, 1 = crash/hang, 2 = usage / boot failure. Crash
  directories written by the engine contain a `run.sh` that calls it.
  `--state-checks CHECKS` runs the target's state checks at each
  program's checkpoint and after it (`"state"`: violations per program
  and phase, with the state read); `--exit-report` classifies an ASan
  report written while the compositor exits (`"exit_status"`). Either
  makes a finding exit 1.
- **`checkpoint.py`**: runs `wlfz-client --checkpoint` and calls back at
  each program's checkpoint; `violations(inst, phase, checks)` keeps the
  state-check violations that are still there 0.3 s later.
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
   reproducers). For `fuzz.py run --config-variants`, also
   `instance_variant(rng, ubsan_halt)`, which returns a random variant
   string that `Instance(variant=V)` boots, and optionally
   `variant_text(V)`; V alone must determine what the variant changes.
   For `--state-checks`, the `Instance` implements
   `state_check(phase, checks)`: a sorted list of violation strings, each
   a check name with a low-cardinality detail (they are bucket keys);
   `phase` is "checkpoint" (the program's windows still mapped) or "post"
   (its clients gone); `checks` is the `--state-checks` value.
   Optionally `checkpoint_cmd()`, the command letters the client gets
   back at the checkpoint (e.g. sway's `k`: report the keyboard focus),
   and `client_state_check(results, checks)`, violations from the state
   read at the checkpoint and the client's result together.

A compositor that needs no setup and no ctl can be fuzzed without a target
package: `--target none --compositor "CMD ARGS"` boots it with
`CommandInstance` and the default readiness and liveness checks.

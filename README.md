# wl-fuzzer - coverage-guided Wayland protocol fuzzer and DSL

wl-fuzzer finds request sequences that crash, hang, or trip sanitizers in a Wayland
compositor or its libraries. A test case is a *program*: a short text file that
connects clients, binds globals, creates objects, sends requests, and reacts to
events. The client interpreter (`wlfz-client`) runs a program; the fuzzer
generates and mutates programs, keeps the ones that reach new code, and
buckets the ones that crash.

Nothing outside `targets/` knows a particular compositor. A *target* tells the
fuzzer how to boot one, how to recognize its own frames in a crash, and how
to act on it out of band (`ctl`). There are two targets, `targets/sway`
and `targets/labwc` (protocol only, no `ctl`); any compositor can also
be run with no target package, through `--compositor CMD`.

## The language

One operation per line. `#` starts a comment.

| Operation | Meaning |
|---|---|
| `connect c0` | open client connection `c0` |
| `bind c0 comp wl_compositor 6` | bind a global as object `comp`; the version is clamped to the advertised one |
| `bind! c0 x wl_seat 99` | bind with exactly the requested version, even if it is too high |
| `req obj.method args...` | send a request |
| `roundtrip c0` | sync: wait until the compositor has processed everything sent so far |
| `dispatch c0` | read and dispatch pending events |
| `wait 20` | sleep 20 ms |
| `shot 0 /tmp/out.ppm` | save what output 0 shows, for the caller to check |
| `disconnect c0` | close the connection |
| `connect c1 sec` | connect as a sandboxed client, through the last `h:listen_sock` given to a security context |
| `name off o:$ev:dd.enter.4` | name the object in an event arg (here a drag's `wl_data_offer`) |
| `sendsize c0 4000` | c0's data sources write 4000 bytes into each `send` fd |
| `ctl "COMMAND"` | hand COMMAND to the target, e.g. a sway IPC command; skipped when the target has none or its policy denies it (`ipc "COMMAND"`, its old name in programs from earlier campaigns, is accepted too) |
| `x11 SUBCOMMAND ...` | act as an X11 client of the compositor's X server (Xwayland), e.g. `x11 create x0 w0 root 0 0 640 480`; see [client/README.md](client/README.md#x11-ops) |

Arguments are typed by a prefix:

| Form | Meaning |
|---|---|
| `i:5`, `u:5` | signed / unsigned integer |
| `s:"text"` | string (C-style escapes such as `\xc3\xa9`) |
| `o:name`, `o:null` | a previously created object, or null |
| `new:name` | create a new object and name it |
| `h:shm:SIZE:...` | a file descriptor, here a shared memory file of SIZE bytes |
| `h:shm:solid:WxH:RRGGBB`, `h:shm:quad:WxH`, `h:shm:checker:WxH` | shared memory holding a picture: one colour, a colour per quadrant, a checkerboard |
| `$ev:obj.event.N` | the N-th argument of the last `event` received on `obj` |
| `$ev!:obj.event.N` | like `$ev`, but each received value can be used only once |
| `$serial` | the last serial sent by the compositor |

A request that does not type-check is not sent. It is recorded as a skip with
a reason (`skip:argc`, `skip:argtype`, `skip:null`, `skip:no_request`, and so
on), so a program can be mostly valid and still run to the end. The `$ev!`
form exists so that a duplicated acknowledgement is recorded as `skip:stale`
rather than as a second protocol error.

## Examples

A correct toplevel: create a surface, wait for the configure, acknowledge it
with a shared memory buffer, and check that a repeated acknowledgement is
skipped rather than sent.

```
# wlfz v1
connect c0
bind c0 comp wl_compositor 6
bind c0 shm wl_shm 1
bind c0 wm xdg_wm_base 5
req comp.create_surface new:surf
req wm.get_xdg_surface new:xs o:surf
req xs.get_toplevel new:top
req top.set_title s:"wlfz example"
req surf.commit
roundtrip c0
req xs.ack_configure u:$ev:xs.configure.0
req shm.create_pool new:pool h:shm:65536:80 i:65536
req pool.create_buffer new:buf i:0 i:128 i:128 i:512 u:0
req surf.attach o:buf i:0 i:0
req surf.damage_buffer i:0 i:0 i:128 i:128
req surf.frame new:cb
req surf.commit
roundtrip c0
req xs.ack_configure u:$ev!:xs.configure.0
req xs.ack_configure u:$ev!:xs.configure.0
roundtrip c0
```

Invalid requests are not errors in the program itself. Here the arguments are
missing or have the wrong type, so each line is skipped; then a request with a
serial that was never sent is sent, and the compositor should answer with a
protocol error, not crash:

```
# wlfz v1
connect c0
bind c0 comp wl_compositor 6
bind c0 wm xdg_wm_base 5
req comp.create_surface new:surf
req wm.get_xdg_surface new:xs o:surf
req xs.get_toplevel new:top
req top.set_title
req top.set_title i:5
req top.no_such_request
roundtrip c0
req xs.ack_configure u:123456
roundtrip c0
```

Binding a global at a version above what it advertises is clamped with
`bind`; `bind!` sends the version as written, which is how version violations
are tested:

```
# wlfz v1
connect c0
bind c0 seat_ok wl_seat 99
roundtrip c0
bind! c0 seat_bad wl_seat 99
roundtrip c0
```

More programs are in [`client/examples/`](client/examples/).

## Build and run

```sh
make -C client TARGET=sway     # or no TARGET: ctl ops are then skipped
```

Run a program against a running compositor by setting `WAYLAND_DISPLAY`:

```sh
WAYLAND_DISPLAY=wayland-1 client/build/wlfz-client --result out.json program.wlfz
```

`--result` writes a JSON summary: the operations executed, the skipped
operations with their reasons, protocol errors, and events received. `--trace`
prints each operation as it runs.

## Fuzzing

```sh
make -C coverage
targets/sway/build.sh asan ~/src/sway
engine/fuzz.py run --target sway --build asan --workers 4 --out out/run1
```

Crashes land in `out/run1/crashes/<bucket>/`: the minimized programs
(`programs/*.wlfz`), `report.txt` with the sanitizer report, and a `run.sh`
that replays them through `harness/repro.py`. A crash bucket is the sha1 of
its `stack_sig` (the top frames of the compositor's own code).

`--config-variants` boots every instance with a random variant from the
target (for sway, a set of config profiles: bindings, rules, input,
outputs and more; see [targets/sway/README.md](targets/sway/README.md#config-variants)),
drawn from `--rng-seed`. Confirmation and minimization re-run a finding on
the variant it was found on, and the finding records it: `variant` and
`target_spec.variant` in `repro.json`, `--variant V` in `run.sh`, and the
config lines in `variant.txt`. `--variant V` fixes one variant for a run
or a replay.

Variants and X11 can run on part of the workers.
`--config-variant-workers N` limits variants to the last N workers, and
`--x11-workers M` makes workers 0..M-1 fuzz the target's X11 build
(sway: `BUILD-xwl`, Xwayland on, `x11` ops generated; see
[targets/sway/README.md](targets/sway/README.md#xwayland)). Their
findings record that build in `repro.json` and `run.sh`. Worker 0 primes
the corpus from the seeds, so with M > 0 the X11 seeds run with an X
server. With `N + M <= --workers` the two sets don't overlap. All
workers share one coverage map, so the X11 build must have the same
coverage layout as the build: the target's `x11_build` returns it only
then.

`--nogesture-workers N` makes the first N odd-numbered workers (never
worker 0) run without gesture bindings: the sway default config's
`bindgesture swipe:3` and friends swallow synthetic swipes, so gesture
events never reach clients on the other workers. Their variant gets the
`nogestures` profile (with a random variant's `gestures` profile dropped)
and findings record it like any other variant.

`--ipcsub-workers N` runs the target's passive IPC event subscriber
(sway: `targets/sway/ipcsub.py`, gated by `WLFZ_SWAY_IPCSUB`) on only N
workers, setting it off (`WLFZ_SWAY_IPCSUB=0`) on the remaining workers.
Because the subscriber issues asynchronous IPC queries in response to
compositor events, isolating it to a subset of workers preserves IPC
event/query coverage while cutting coverage flicker on the rest. When the
target supports it, N defaults to `ceil(workers / 4)` (e.g. 4 of 16, 2 of
6, 1 of 4; or 0 if `WLFZ_SWAY_IPCSUB=0` is set in the environment).
`stats.json` records `ipcsub_workers`, `cov_confirms`, `confirm_rate`,
and per-lane `ipcsub_stats` (`ipcsub` vs `no_ipcsub`).

`--ndebug-workers K` makes K workers fuzz the target's release-style
build, compiled with `NDEBUG` as distributions ship it (sway:
`BUILD-ndebug`, see
[targets/sway/README.md](targets/sway/README.md#release-builds-ndebug)).
They are the K workers before the `--config-variant-workers` ones, after
the X11 ones, and never worker 0. In single-build mode (without
`--build-mix`), their binaries differ from the main build's, so they run
without coverage (and without `--state-feedback`), take parents from the
corpus and never add to it. With `--build-mix`, each slot's NDEBUG build
gets its own `<slot>-ndebug` virgin map (`virgin-<slot>-ndebug.bin` and
`.json`), runs with coverage, and adds confirmed-novel programs
(`*_ndcov.wlfz`) back to the shared corpus (state feedback stays off on
NDEBUG workers). To keep NDEBUG-only novelty from flooding the shared
corpus, the engine tracks rolling 1-hour corpus additions for NDEBUG vs
normal workers (`ndebug_corpus_rate` in `stats.json`) and caps NDEBUG
per-worker additions at `--ndebug-max-rate-ratio` (default `1.5`, with a
small hourly floor per NDEBUG worker; `0` disables the cap); capped
cases still update the NDEBUG virgin map so they are not re-confirmed.
Their findings record that build, `hits_by_build.json` (and
`hits_by_build` in each `repro.json`) counts every bucket's hits per
build and kind, and `stats.json` has `execs_by_build`. The kind matters
when an assertion's frames are also where the release build crashes:
both land in one bucket (same `stack_sig`), as kind `assert` on the
build and e.g. `asan` on the NDEBUG one.

`--upload-fail-weight W` (default 0: off) adds a mutator for client
buffers that wl_shm accepts but the renderer can't upload: RGB565 or
BGR565 at an odd width with a tight stride, whose rows pixman rejects
because they aren't a whole number of 32-bit words. A wlroots compositor
logs "Failed to upload buffer" and keeps the surface's committed state
with no texture. The mutator alternates such buffers with good ones on a
toplevel, popup, layer surface, cursor or input-method popup, or on a
subsurface of one, with and without a viewport, or on a surface the
program already has ([engine/bufgen.py](engine/bufgen.py)).
`--txn-weight W` (default 0) adds a mutator, `engine/txngen.py`, for
clients that are slow to answer configures. One mapped toplevel gets a
configure and then acks it after the compositor's transaction timeout,
acks only a newer one, never acks while staying connected, or acks at
once and commits late. Meanwhile other windows close or their clients
quit, and the target's commands change the tree (sway: moves, scratchpad,
reaped splits, synth drags held across the wait; see
[targets/sway/README.md](targets/sway/README.md#transaction-timing)).
Waiting past a timeout costs wall time, so keep W low.
`--proto-weight W` (default 0) adds a mutator, `engine/protogen.py`, for
protocol code that needs several clients, input devices and the
compositor to act in order. Each insertion is one whole flow on clients
the program doesn't use: a security context with sandboxed clients,
drag and drop between two windows by touch or pointer with a drag icon,
a tablet tool's cursor set by `wp_cursor_shape_v1` and `set_cursor`,
`wl_fixes`, screencopy with the cursor overlaid while it moves, a
virtual keyboard switching between an XKB keymap and `NO_KEYMAP` while a
`wl_keyboard` of its seat stays live (`vkmap`),
Wayland-to-Wayland clipboard/primary/data-control paste (`wlsel`),
`zwlr_output_manager_v1` test/apply configurations (`outmgr`), wlroots
object-lifetime sequences (transient seat destruction during active
drag/grab/constraint/inhibitor/tablet use, output unplug/reconfigure
during drag/popup/layer-surface use, input hotplug mid-gesture/drag,
and manager-before-child teardown orderings), named shared-memory fd
flows (`shmfd` in `protogen.py` and `m_shm_fd` in `mutate.py`, creating
persistent `fd_shm` / `h:$NAME` memfds and truncating, growing, rewriting
and closing them before/after commit for shm pools, screencopy targets,
virtual keyboard keymaps, gamma tables and ICC profiles), GPU-renderer flows
(`zwp_linux_dmabuf_v1` two-stage flows that first render a valid 1-, 2-,
or 3-plane `h:udmabuf` buffer via async `create`/`created` or
`create_immed` and then apply one targeted parameter or lifecycle
mutation, paired with single-mutation DMA-BUF mutations in `mutate.py`;
`wp_linux_drm_syncobj_manager_v1` explicit sync with `h:syncobj[:PT]`
and `syncobj_signal` when advertised with an accessible render node;
and `wp_color_manager_v1`), and on
X11 workers the clipboard and primary selection both ways across
Xwayland (with INCR) and a Wayland drag over an X window. The input comes
from the target (sway: `synth`, so `-input` builds); flows that need it
are left out without it. `--x11-xfer` adds data transfers across
Xwayland by slow and dying clients, checked by the client (state
findings `xfer:*`; see [targets/sway/README.md](targets/sway/README.md)).

`--state-feedback keep` also keeps a program that reaches a new
compositor state, not only new edges. The client samples the state at
checkpoints in each program (for sway, `GET_TREE` over IPC; see
[targets/sway/README.md](targets/sway/README.md#tree-state-feedback)),
the target turns each sample into a few normalized features, and a
program with a feature no earlier program reached is re-run once and
kept as `<id>_state.wlfz` if it reaches it again. `observe` samples and
counts but keeps nothing for a state. `stats.json` counts `states`
(distinct features), `state_sigs` (distinct whole samples),
`state_kept` and `state_flaky`; `worker*/states.txt` lists the first
5000 new features per worker. `--state-max-share F` stops keeping
programs for a state once they are F of the corpus, and
`--state-feedback-workers N` limits state-feedback sampling to the first
N coverage workers. Findings record
`state_checkpoints` in `repro.json`, and `run.sh`, `minimize` and
`triage` replay with the checkpoints on (`cmin` keeps programs for
their edges only).

Resume and persistence: when resuming into an existing `--out`, the engine
preloads confirmed buckets from `<out>/{crashes,hangs,state}` alongside
`--known`, restores the persisted coverage virgin map (`virgin.bin`,
keyed to the target build fingerprint and map size) so restarts skip
re-priming (`--reprime` forces priming), and preserves per-build and
per-renderer request execution statistics under `<out>/reqstats/<label>.json`
(summarized in `by_build` of `<out>/reqstats.json`) so switching phases
or renderers does not overwrite earlier phases' request counts. Corpus
files also carry comment headers (`# wlfz-variant:`, `# wlfz-died:`,
`# wlfz-srv:`) feeding observed client deaths and server-created objects
(`cN_IFACE_K`) back into mutation (falling back to `_0` guesses when
absent). Compositor crashes during startup (`BootCrash`) are recorded
under `crashes/` (`boot_crashes` in `stats.json`) and retried with a
fresh variant before failing a worker.

Mixed-build campaigns: `--build-mix NAME=PATH[:BUILD][@WEIGHT],...`
(repeatable, with optional `--build-shares NAME=W,...`) splits workers
across multiple compositor builds in one campaign (default equal share,
e.g. 50/50 for two builds). All builds share one corpus and one
state-feedback bitmap (`states.bin`), while each distinct binary keeps
its own coverage virgin map (`virgin-<name>.bin` and `virgin-<name>.json`,
falling back to legacy `virgin.bin` when its fingerprint matches) so edge
positions are never mixed across binaries. Worker splits (`--x11-workers`,
`--ndebug-workers`, `--config-variant-workers`, `--nogesture-workers`,
`--ipcsub-workers`, `--fast-txn-workers`, `--state-feedback-workers`)
apportion proportionally across builds. Every finding records `build_name`, `build_label`,
`hits_by_build`, and (for newly confirmed buckets) `cross_build` /
`cross_build_status` (`both`, `only:<build>`, `partial`) from replaying
the finding once on each other build in the mix; `stats.json` adds
`by_build` (per-build throughput, edges, and known-crash reboot overhead).
`fuzz.py cmin` accepts `--build-mix`, `--ndebug` (also evaluate each
slot's NDEBUG build, one more run of every input per build; without it,
programs only NDEBUG builds need are dropped), and `--write-virgin DIR`
to preserve coverage across all evaluated builds while updating virgin
maps. `fuzz.py merge` combines
multiple campaign directories (corpora, `states.bin`, matching virgin
maps including `<slot>-ndebug` and separate `<slot>-xwl`, findings, hit
counters, and `known-extra/`, with optional `--replay-edges` / `--cmin`
/ `--ndebug` for unmatched builds), and `fuzz.py report` renders a
build-tagged Markdown summary with a `Coverage maps` table and NDEBUG
corpus rate stats from an `out/` directory.

Hangs land in `out/run1/hangs/<bucket>/`. When the compositor stops
answering, the harness samples its stack with gdb before killing it
([harness/README.md](harness/README.md#hangs)), and the bucket is the
sha1 of `"hang|" + stack_sig`, so programs stuck in the same place share
one bucket, counted in `hits` like crashes. `repro.json` keeps the
`stack_sig`, the hang `type` (loop, blocked, idle, ...), the program's
own sha1 (`program_sha`) and the re-run's sig (`confirm_stack_sig`);
`hang-stacks.txt` and `report.txt` have the raw samples. Client timeouts
where the compositor stays responsive (no compositor hang stack) are
counted in `client_timeouts` / `client_timeouts.json` rather than creating
per-program hang buckets.
State checks find bugs that leave the compositor's state wrong without
crashing. With `--state-checks` (default: the target's default set; `none`
turns them off), every case is run with `wlfz-client --checkpoint`: when
the program is done and synced, with its windows still mapped, the
client waits while the engine reads the target's state checks (for sway,
`GET_TREE`, `GET_WORKSPACES` and `GET_SEATS`; see
[targets/sway/README.md](targets/sway/README.md#state-checks)), and again
once the client has hung up. The coverage of the checks' own requests is
not credited to the program. A violation counts if it is still there
0.3 s later and wasn't already there after the previous case (state
carries over between the cases of one instance). Findings land in
`out/run1/state/<bucket>/`, keyed by the sha1 of `"state|" + violation`
(the check's name and a low-cardinality detail, such as
`tree:empty_split(workspace)`), and are confirmed and minimized like
crashes; `report.txt` has the tree as it was, and `run.sh` replays with
`repro.py --state-checks`.

Exit reports: when the engine restarts an instance (every `--restart-n`
cases), it reads what the sanitizers wrote while the compositor exited,
so a use-after-free in teardown becomes a finding in `crashes/` of kind
`exit`, keyed by `"exit|" + stack_sig`. It is confirmed by replaying the
last programs and then the whole history since the boot, and not
minimized (`fuzz.py minimize` can do that later). `--no-exit-reports`
turns this off. `--lsan-worker` enables LeakSanitizer (`detect_leaks=1`)
on one worker's fuzzing boots so periodic restarts record compositor/wlroots
direct leaks in `crashes/` (`kind: "leak"`, keyed by `"leak|" + stack_sig`,
skipping third-party and one-time startup allocations).

`repro_c/wlfz2c.py` turns a program into a standalone C reproducer that needs
only libwayland-client.

| directory | contents |
|---|---|
| `client/` | `wlfz-client`, the program interpreter ([README](client/README.md)) |
| `engine/` | mutator, scheduler, bucketing, minimizer |
| `harness/` | compositor instances, crash classification, `repro.py`, `launch.py` ([README](harness/README.md)) |
| `coverage/` | the coverage shim linked into instrumented compositors |
| `seeds/` | hand-written valid and invalid programs, and their generators |
| `repro_c/` | C reproducer generator and verifier |
| `protocols/` | wlroots protocol XMLs, vendored because wayland-protocols does not ship them |
| `targets/` | per-compositor code: [`sway`](targets/sway/README.md), [`labwc`](targets/labwc/README.md), `none` |

To support another compositor, add `targets/<name>/` (see "Writing a target"
in [harness/README.md](harness/README.md)) and rebuild the client with
`TARGET=<name>`.

# sway target

Fuzzes sway (and with it wlroots, libwayland-server, libxkbcommon, libdrm and
pixman) on wlroots' headless backend with the pixman renderer.

```
targets/sway/build.sh asan  ~/src/sway     # also: plain, planted
make -C client TARGET=sway [SWAY_SRC=~/src/sway]
engine/fuzz.py run --target sway --build asan --out out/run1 --workers 4
```

`SWAY_SRC` makes the client use that checkout's exact protocol XMLs
(subprojects included); without it, the system's wayland and
wayland-protocols plus the wlroots XMLs vendored in the top-level
`protocols/` are used, and globals newer than those are dropped with a
warning.

## What is sway-specific

| piece | file |
|---|---|
| launcher: config, `WLR_*` env, readiness and liveness via IPC `GET_VERSION` on `$SWAYSOCK` | `instance.py` |
| crash rules: sway/wlroots frames are "ours", `sway_abort`, `sway-src/` prefixes | `instance.py` (`RULES`) |
| `ctl` transport: IPC `RUN_COMMAND` on `$SWAYSOCK` | `ctl.c` |
| `ctl` policy: allowlist + hard denies | `ctl_policy.c`, `ctl_allowlist.txt` |
| mutator commands: fixed samples + a generator inside the allowlist | `__init__.py`, `ctlgen.py` |
| advertised globals | `globals.txt` |
| builds | `build.sh`, `planted.patch` |
| programs that use `ctl` | `examples/`, `seeds/` |

Every instance gets the config `xwayland disable`, `swaybg_command -`,
`output HEADLESS-1 resolution 1280x800`, and the env `WLR_BACKENDS=headless
WLR_RENDERER=pixman WLR_LIBINPUT_NO_DEVICES=1`.

`SwayInstance` kwargs beyond the base class: `build=asan|planted|plain` or
`root=PREFIX`, and `uninstrumented_pixman=True` (see pixman below);
`inst.ipc(type, payload)` sends a raw IPC request.

## ctl

`ctl "CMD"` is an IPC `RUN_COMMAND`, one connection per program, 2 s reply
timeout; a reply with `"success": false` is listed in `ctl_failed`. The
policy rejects commands containing `;`, `,`, control or non-ASCII bytes, or
any of exec, exit, reload, bind, include, swaybg, swaynag, for_window, bar,
` bg `, background, `input `; then the command must match one of the
regexes in `ctl_allowlist.txt` (each wrapped as `^(RE)$`). These cover:

- focus, move, layout, split, fullscreen, floating, sticky, kill,
  scratchpad, workspace, mark/unmark, swap, resize, border, opacity, gaps
  and inhibit_idle;
- output enable/disable/dpms/power/transform, scale ≤ 4, position, and
  mode/resolution up to 3840x2160;
- create_output and seat cursor commands;
- a `[criteria]` prefix.

`create_output` is capped at 4 per program (`skip:ctl_limit`): outputs
persist across programs, and each costs a swapchain in /dev/shm. Without
`$SWAYSOCK` ctl ops are `skip:ctl_unavailable`.

The engine inserts ctl ops with weight 4 from 45 fixed samples by default;
`--ctl-weight 14 --ctl-gen-ratio 0.85` draws most of them from `ctlgen.py`
instead, which found most of the tree-state bugs.

## Builds

`build.sh VARIANT SWAY_SRC` installs to `build/inst-VARIANT/opt/sway`
(`$WLFZ_SWAY_BUILDS` moves `build/`):

| build | what |
|---|---|
| `asan` | sway + wlroots, libwayland, libxkbcommon, libdrm, pixman: `-fsanitize=address,undefined -fno-omit-frame-pointer -fsanitize-coverage=trace-pc`, every DSO links `libcov_shim.so` |
| `planted` | same + `planted.patch` (only `sway/desktop/xdg_shell.c`) |
| `plain` | no coverage, no sanitizers, for triage |

Instrumentation, measured on an asan build of sway master 9bb43093
(`nm -D -u`, `objdump -d`, `readelf -d` on the installed files):

| file | calls to `__sanitizer_cov_trace_pc` | `__asan_report*` / `__ubsan_handle*` | NEEDED order |
|---|---|---|---|
| bin/sway | 15690 | yes / yes | libasan.so.8, libcov_shim.so, ... |
| libwlroots-0.21.so | 23491 | yes / yes | libasan.so.8, libcov_shim.so, ... |
| libwayland-server.so.0 | 1489 | yes / yes | libasan.so.8, libcov_shim.so, ... |
| libxkbcommon / libdrm / libpixman | 9746 / 1764 / 18480 | yes / yes | same |

libasan.so.8 / libubsan.so.1 (GCC 14) define `__sanitizer_cov_trace_pc_guard`
and `_indir` but not `__sanitizer_cov_trace_pc`, so ASan stays first and the
shim still receives every callback.

### Planted bugs (validation only)

- **P1**: toplevel title exactly `WLFZ_PLANTED_P1` -> 1-byte heap-buffer-overflow
  (`malloc(len)` + `memcpy(len+1)`). Checked in sway's `set_title` handler
  (mapped toplevel) **and** in `handle_map` (title set before map), because
  sway only attaches its set_title listener at map time.
- **P2**: any commit of an xdg_toplevel-role surface whose current buffer
  scale is 7 -> NULL member store. UBSan (`-fsanitize=null`) catches it first,
  so it is reported as kind `ubsan`.

## Tests

- `tests/test_classify.py`: classification with sway's rules on recorded
  reports (no compositor).
- `tests/test_hang_classify.py`: hang stack signatures on gdb and ASan
  hang captures recorded from the campaign fix build (no compositor).
- `tests/test_hang_live.py [--build B | --root P] [--loop-root P] [--engine]`:
  a SIGSTOPped sway (the `client/test.sh` "hung compositor -> exit 5"
  case) gets `stack_sig` `server_run|main`, type `stopped`; with a wlroots
  b79e7f2 build as `--loop-root`, `tests/data/hang_popup_double_grab.wlfz`
  spins in `xdg_popup_grab_end` and `repro.py` reports
  `xdg_popup_send_popup_done|xdg_popup_grab_end|xdg_pointer_grab_button`,
  type `loop`; `--engine` checks that two programs with that hang make one
  engine hang bucket.
- `tests/selftest.py ubsan|classify|kinds|seeds|coverage|perf|repro [--build B]`:
  harness checks against real builds.
- `tests/test_ubsan_live.py CRASHES_DIR`: non-fatal UBSan on the asan build,
  using three recorded crash buckets.

Results measured on the asan/planted/plain builds of sway master:

- **UBSan-clean** (`ubsan`, halt off): idle 2 s + 5 toplevel clients + IPC
  `workspace`, `split h`, `layout tabbed`, `create_output`,
  `output HEADLESS-1 scale 2`, `floating toggle`: 0 UBSan and 0 ASan reports,
  so halt_on_error=1 needs no suppressions file. All 152 seeds (halt off):
  client rc 0, 0 UBSan reports; one real crash,
  `invalid/virtual_keyboard_bad_keymaps.wlfz` -> asan `BUS`,
  `virtual_keyboard_keymap|main` (wlroots mmaps the client keymap with the
  client-given size; SIGBUS past EOF).
- **classify** (planted):

  | case | kind | summary | stack_sig |
  |---|---|---|---|
  | clean (title before+after map) | null | | |
  | P1 title before map | asan | heap-buffer-overflow (WRITE of size 16) | `wlfz_planted_p1\|handle_map\|wlr_surface_map` |
  | P1 title after map | asan | heap-buffer-overflow (WRITE of size 16) | `wlfz_planted_p1\|handle_set_title\|xdg_toplevel_handle_set_title` |
  | P2 scale 7 + commit | ubsan | member access within null pointer of type 'struct wlfz_planted_box' | `wlfz_planted_p2\|handle_commit\|surface_commit_state` |
  | near miss (`WLFZ_PLANTED_P`, scale 6) | null | | |
- **kinds**: SIGTERM -> `exit` (code 0); SIGSEGV -> `asan` (SEGV) on asan /
  `signal` 11 on plain; SIGABRT -> `assert` on both; SIGSTOP -> `hang`;
  `hard_rss_limit_mb=40` -> `asan` "hard rss limit exhausted".
- **coverage** (asan): start-up 8069 edges; 1 s idle 926; one toplevel client
  run 3687, 3328 of them not in the idle map. The same run on a second boot:
  3685 edges, Jaccard 0.9995, i.e. edge ids are stable across restarts.
- **perf**: start-up (spawn -> IPC reply) asan 0.06 s, plain 0.02 s. Idle
  RSS asan ~88 MB, plain ~20 MB. One testclient run + settle + cov_read:
  median 1.6 ms asan, 0.9 ms plain.
- **pixman**: the per-subproject `-Dpixman:c_args` override does not take
  effect (meson 1.7), so pixman is instrumented too: ~935 extra edges of
  rendering noise and ~12 MB RSS, no measurable CPU cost.
  `uninstrumented_pixman=True` loads the plain build's libpixman instead.

## Seeds

`seeds/` holds the 22 valid programs that use `ctl` (generated by
`seeds/gen.py` from `seeds/gen_sway.py` here, with the shared
`seeds/gen/lib.py`); `engine/fuzz.py run --target sway` loads them by
default next to the generic `seeds/`. Outputs made with `create_output` accumulate for the life of the
instance (HEADLESS-2, -3, ...), so `wl_output@1` and `zwlr_output_head_v1_1`
may be a different output in later cases.

Validation of all 152 seeds against plain sway master (`seeds/tools/validate.py
--target sway --build plain`):

- **fresh** (new sway per seed), all seeds, then the 77 valid ones twice
  more: sway stayed alive after every seed. Valid seeds: 0 protocol errors,
  0 skips, 0 degraded ops, every `# expect:` event seen.
- Invalid seeds: 70/75 end in a protocol error. The other 5
  (`data_source_reuse`, `shm_destroy_buffer_while_attached`,
  `shm_pool_larger_than_fd`, `text_input_ime_misuse`,
  `xdg_popup_destroyed_parent`) are tolerated without an error, and sway
  survives. sway/wlroots sometimes posts the error on another object than
  the protocol names, e.g. `wl_shm_pool` instead of `wl_shm`, `xdg_wm_base`
  for a bad ack serial, or the display for a destroyed-parent error.
- **batch** (one sway, all seeds back to back): sway survives all of them;
  about 20 valid seeds then degrade (ack errors, missed pointer focus or
  missed expects), from state left by earlier seeds and from timing.

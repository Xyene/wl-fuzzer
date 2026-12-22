# sway target

Fuzzes sway (and with it wlroots, libwayland-server, libxkbcommon, libdrm and
pixman) on wlroots' headless backend with the pixman renderer.

```
targets/sway/build.sh asan  ~/src/sway     # also: plain, planted, *-input
make -C client TARGET=sway [SWAY_SRC=~/src/sway]
engine/fuzz.py run --target sway --build asan --out out/run1 --workers 4
```

`SWAY_SRC` makes the client use that checkout's exact protocol XMLs
(subprojects included); without it, the wayland and wayland-protocols XMLs
a `build.sh` build installed (`$WLFZ_SWAY_BUILDS/inst-*/opt/sway/share`)
come first, then the system's, plus the wlroots XMLs vendored in the
top-level `protocols/`. Globals in `globals.txt` the client has no XML for
are dropped from `build/protocols.json` with a warning, and newer versions
are capped at the XML's, so the engine never binds what the client can't
speak.

## What is sway-specific

| piece | file |
|---|---|
| launcher: config, `WLR_*` env, readiness and liveness via IPC `GET_VERSION` on `$SWAYSOCK` | `instance.py` |
| crash rules: sway/wlroots frames are "ours", `sway_abort`, `sway-src/` prefixes | `instance.py` (`RULES`) |
| `ctl` transport: IPC `RUN_COMMAND` on `$SWAYSOCK` | `ctl.c` |
| `ctl` policy: allowlist + hard denies | `ctl_policy.c`, `ctl_allowlist.txt` |
| mutator commands: fixed samples + a generator inside the allowlist | `__init__.py`, `ctlgen.py` |
| advertised globals | `globals.txt` |
| builds | `build.sh`, `planted.patch`, `synth-input.patch` |
| programs that use `ctl` | `examples/`, `seeds/` |

Every instance gets the config `xwayland disable` (`xwayland force` with
Xwayland on, see below), `swaybg_command -`,
`output HEADLESS-1 resolution 1280x800`, and the env `WLR_BACKENDS=headless
WLR_RENDERER=pixman WLR_LIBINPUT_NO_DEVICES=1` (another renderer with
`--renderer`, see GPU renderers below).

`SwayInstance` kwargs beyond the base class:
`build=asan|planted|plain[-input]` or `root=PREFIX`, `renderer=pixman|gles2|vulkan`,
and `uninstrumented_pixman=True` (see pixman below);
`inst.ipc(type, payload)` sends a raw IPC request.

Every standalone instance runs a passive IPC subscriber, as a status bar
does (`ipcsub.py`, a separate process started once sway is up; off with
`WLFZ_SWAY_IPCSUB=0`). Under `engine/fuzz.py run`, `--ipcsub-workers N`
isolates the subscriber to N workers (default `ceil(workers / 4)`, or 0
when `WLFZ_SWAY_IPCSUB=0` is set in the environment) and sets
`WLFZ_SWAY_IPCSUB=0` on the remaining workers to reduce coverage flicker.
It subscribes to all ten event types (workspace,
output, mode, window, barconfig_update, binding, shutdown, tick,
bar_state_update, input), reads and parses every event, and like waybar
answers workspace, window, output, input, mode and bar events with
`GET_WORKSPACES`, `GET_TREE`, `GET_OUTPUTS`, `GET_INPUTS`,
`GET_BINDING_STATE` or `GET_BAR_CONFIG`, one request at a time. Every 4th
event it instead sends the next of `GET_MARKS`, `GET_BAR_CONFIG` (then each
bar id), `GET_VERSION`, `GET_BINDING_MODES`, `GET_CONFIG`, `SYNC`,
`GET_BINDING_STATE`, `GET_SEATS` and `SEND_TICK`. sway builds event JSON
only when someone listens (`ipc_has_event_listeners`), so without it none
of that code runs. sway's IPC writes never block: a reader 4 MB behind is
dropped, and the subscriber then reconnects. Its counters (events per type,
replies, parse errors, reconnects, invalid JSON) go to `ipcsub.json` in
the instance dir and are in `inst.ipcsub_stats` after `stop()`; with
`WLFZ_SWAY_IPCSUB_LOG=FILE` each instance appends them to FILE. It parses
strictly, as the state checks do (`statecheck.loads`): a `NaN` or
`Infinity` in an event or reply, or bytes that aren't UTF-8, is an
`ipc:invalid_json(FIELD)` or `ipc:invalid_utf8` violation at the next
state check (see [State checks](#state-checks)).

Session locks don't outlive the program that made them: a program whose
lock client exits while locked leaves an abandoned lock, and the instance
would stay locked for every later program. After a program that uses
`ext_session_lock_manager_v1`, the instance locks and at once unlocks
before the next one (`lockreset.py`, as a restarted screen locker replaces
an abandoned lock; off with `WLFZ_SWAY_LOCK_RESET=0`). The engine's backend
and `harness/repro.py` both call the `before_program` / `program_done`
hooks, and the backend runs a multi-program replay one client per program,
as fuzzing does, so the hooks run between them there too.

Outputs outlive the program that made them, so an instance would gather
dozens of them over its 200 programs (a measured campaign-like run started
more than half of its programs with 20 or more). After a program that runs
`create_output`, the instance unplugs the newest outputs (highest
`HEADLESS-N`) beyond the oldest 4 before the next program, as on a desk
with a laptop and three monitors (`WLFZ_SWAY_MAX_OUTPUTS=N`, 0: no limit).

## ctl

`ctl "CMD"` is an IPC `RUN_COMMAND`, one connection per program, 2 s reply
timeout; a reply with `"success": false` is listed in `ctl_failed`. The
policy rejects control or non-ASCII bytes and any of exec, exit, include,
swaybg, swaybar, status_command, swaynag, for_window, xkb_file (`bind*`,
`bar`, `input`, and `output bg` are allowed only in the fixed allowlisted
forms). A command may be a list of up to 3 commands joined by `,` or `;`
outside double quotes; each must match one of the regexes in
`ctl_allowlist.txt` (wrapped as `^(RE)$`) on its own. Binding lines
(`bindsym`, `bindcode`, `bindswitch`, `bindgesture`) end in ` <CMD>`:
`ctl_policy.c` matches the binding prefix (restricted flags, virtual
`--input-device=` IDs, small key/button/code/switch/gesture sets) and then
checks the bound command against the plain allowlist patterns, rejecting
nested `bind*`/`unbind*`, `reload` (no reload loops), `create_output`,
`output` power/dpms/disable/enable/toggle/unplug, `synth`, `input` and
`bar` inside bound commands while keeping every hard deny in
`ctl_policy.c` active across the full string (so `bindsym ... exec` or
`exit` is always denied). These cover:

- focus, move, layout, split, fullscreen, floating, sticky, kill,
  scratchpad, workspace, mark/unmark, swap, resize, border, opacity, gaps
  and inhibit_idle;
- runtime `bindsym`/`unbindsym`, `bindcode`/`unbindcode`,
  `bindswitch`/`unbindswitch` and `bindgesture`/`unbindgesture` with flags
  (`--whole-window`, `--border`, `--exclude-titlebar`, `--release`,
  `--locked`, `--inhibited`, `--no-repeat`, `--to-code`, `--no-warn`,
  `--reload`, `--exact`, `--input-device=<virtual id>`), keys,
  `button1`-`button9`, `BTN_*`, switches and gestures, bound to any safe
  allowlisted command;
- output enable/disable/dpms/power/transform, scale, position, and
  mode/resolution, limited to real values (see "Realistic hardware values");
- create_output, output hot-unplug (`output NAME|- unplug`, which destroys
  the output as a pulled cable does) and seat cursor commands;
- `reload`, which re-reads the instance's own config file, variant
  included;
- a `[criteria]` prefix.

`create_output` is capped at 4 per program (`skip:ctl_limit`): outputs
persist across programs, and each costs a swapchain in /dev/shm. Without
`$SWAYSOCK` ctl ops are `skip:ctl_unavailable`.

The engine inserts ctl ops with weight 4 from 45 fixed samples by default;
`--ctl-weight 14 --ctl-gen-ratio 0.85` draws most of them from `ctlgen.py`
instead, which found most of the tree-state bugs.

`ctlgen_cov.py` supplies 30% of non-synth generated commands
(`WLFZ_SWAY_CTLGEN_COV=RATIO`, `0` turns it off): command lists, runtime
`input` commands for the synth devices, `bar mode|hidden_state VALUE [ID]`,
`mode NAME`, runtime `bind*`/`unbind*`, output `bg ... solid_color`,
`color_profile srgb`, `hdr`, `subpixel vrgb`/`vbgr` and `pos`, more
criteria tokens, and `font`, `client.*`, `title_format`, `titlebar_*`,
`mouse_warping`, `workspace_auto_back_and_forth` and `seat` idle settings.

### Realistic hardware values

Only values a real device reports, or a user sets, are allowed and
generated: a crash that needs a 1000 Hz display or a 1x1 mode is not worth
chasing. Client protocol input is not limited this way (a client may send
any `zwlr_output_configuration_head_v1.set_custom_mode`).
`ctl_allowlist.txt` and `ctlgen.py` hold the same lists.

| value | before | now |
|---|---|---|
| output mode (`mode`, `resolution`, `res`, with or without `--custom`) | any WxH from 1x1 to 3840x2160 | 48 real modes from 320x240 to 7680x4320 (below); the generator leaves out the 7 larger than 3840x2160 |
| refresh rate | 0-999.999 Hz | none, 0 (sway picks), or 23.976, 24, 25, 29.97, 30, 48, 50, 59.94, 60, 72, 75, 85, 90, 100, 119.88, 120, 144, 165, 170, 175, 180, 200, 240, 280, 300, 360, 480, 500, 540 Hz, capped per mode group |
| output scale | 0-4 in steps of 0.001 | 0.5-4 in steps of 0.25 |
| gesture fingers | 1-5 for swipe, pinch and hold | swipe 3-5, pinch 2-5, hold 1-5 |
| pinch scale / rotation | 0-999.999 / up to 999 degrees (sway: 0.01-100 / +-360) | 0.1-10 / up to 180 degrees (45 per update) |
| swipe / pinch update deltas | up to 9999 | up to 999 |
| scroll clicks | up to 99 | 1-20 |
| tablet pressure, distance | -999.999-999.999 | 0-1 |
| tablet tilt | -99.999-99.999 (sway: +-90) | +-64 degrees |
| tablet rotation, pad ring | -999.999-999.999 / 0-999.999 | 0 to below 360 degrees |
| tablet slider, pad strip | -999.999-999.999 / 0-999.999 | -1-1, 0-1 |
| tablet wheel | -999.999-999.999 (sway: +-360) | up to 90 degrees |

Unchanged because they are already real: the 8 transforms, `adaptive_sync`,
`render_bit_depth 6|8|10`, `max_render_time` (a user setting), positions,
10 touch slots, 4 pad buttons with 1 ring, 1 strip and 2 modes, and the
synth devices' sizes (a 290x180 mm touchscreen; a 224x148 mm tablet with
the USB id of a Wacom Intuos Pro M, `056a:0357`, which libwacom lists at
229x152 mm). `synth add tablet|pad cintiq24hd` adds a Wacom Cintiq 24HD
instead (`056a:00f4`, 518x324 mm) and its pad as libinput describes it
from libwacom's data: 16 buttons, 2 rings, no strip, and 2 mode groups of
3 modes (group 0: ring 1 and buttons 8-15, group 1: ring 0 and buttons
0-7; the first 3 buttons of a group switch its mode), so a pad has more
than one mode group as on the Cintiq 21UX2, 22HD and 24HD. Absolute synth positions are clamped to the
device. `create_output` stays at 4 per program; outputs persist across
programs until the instance restarts (`--restart-n`, 200 programs by
default) or `output ... unplug` destroys them, and between programs the
instance keeps at most 4 (see above). Headless output names count
up and are never reused, so the generator's unplugs name the focused
output (`output - unplug`) half the time.

Modes, grouped by the highest refresh rate real panels of that size offer:

| refresh up to | modes |
|---|---|
| 120 Hz | 320x240, 480x320, 800x480 (small TFTs); 640x480, 800x600, 1024x768, 1152x864, 1280x768, 1280x800, 1280x1024, 1360x768, 1366x768, 1440x900, 1600x900, 1600x1200, 1680x1050 (VESA DMT); 720x480, 720x576, 1280x720 (CTA-861); 1024x600 (netbooks); 720x1440, 800x1280, 1080x1920, 1200x1920, 1600x2560 (portrait phone, handheld and tablet panels, e.g. the Steam Deck's 800x1280); 2160x1440, 2256x1504, 2880x1800, 2880x1920, 3000x2000, 3200x1800, 3840x2400 (laptops); 4096x2160 (DCI 4K) |
| 540 Hz | 1920x1080 |
| 500 Hz | 2560x1440 |
| 240 Hz | 1920x1200, 2560x1600, 2560x1080, 3440x1440, 3840x1600 (21:9), 3840x1080, 5120x1440, 7680x2160 (32:9), 3840x2160, 5120x2160 |
| 60 Hz | 5120x2880 (5K), 6016x3384 (6K), 7680x4320 (8K, CTA-861) |

Sources: the mode tables of the Linux kernel's EDID parser
(`drivers/gpu/drm/drm_edid.c`): VESA DMT for 640x480 through 1680x1050,
1920x1200, 2560x1600 and 4096x2160 at 60, 72, 75 and 85 Hz, and CTA-861
for 720x480, 720x576, 1280x720, 1920x1080, 2560x1080, 3840x2160,
4096x2160, 5120x2160 and 7680x4320 at 24, 25, 30, 48, 50, 60, 100, 120,
200 and 240 Hz, plus their 1000/1001 variants (23.976, 29.97, 59.94,
119.88). The other modes and rates are those of panels on sale: small
TFTs, netbooks, laptops, tablets and handhelds (e.g. the Steam Deck's
800x1280), 21:9 and 32:9, 5K, 6K and 8K monitors, and 1080p and 1440p
monitors at up to 540 and 500 Hz (esports panels).

For synth: libinput's documentation for the gesture finger counts (swipes
3+, pinches 2+, holds 1+; the kernel reports at most 5 fingers on a
touchpad, `BTN_TOOL_QUINTTAP`) and for the axis ranges: pressure and
distance 0-1, the slider -1-1 and the pad strip 0-1 (-1 when the finger
lifts); rotation and the pad ring are angles in degrees. The tilt range is
the Wacom kernel driver's (`wacom_wac.c`: -64 to 63 degrees).

Every output's buffers are shm files in /dev/shm (wlroots' shm allocator):
a 3840x2160 buffer is 32 MiB, 5120x2880 56 MiB and 7680x4320 127 MiB.
Measured on plain-input, one fresh instance per mode, with docker's
default 64 MiB /dev/shm shared with other runs: after `output HEADLESS-1
mode 3840x2160` sway mapped 31.6 MiB of shm; 5120x2880 with 32 MiB free
and 7680x4320 with 44 MiB free killed sway with SIGBUS. Outputs accumulate,
so a dozen workers with several such outputs each would spend gigabytes of
shm for little new coverage: `ctlgen.gen` generates no mode larger than
3840x2160 (by area, so 3840x2400 and 4096x2160 are left out too). The
policy still allows them for hand-written programs, which need a /dev/shm
that holds every output's buffers; a SIGBUS in a small /dev/shm is shm
exhaustion, not a bug.

The allowlist also has `floating_modifier (none|Mod1|Mod4|Shift|Control)
[normal|inverse]`, the `synth` commands below, and `seat seat0|seat1|*
attach` of a synth device's identifier or `*`, and `seat
seat0|seat1|* fallback true|false` (seat config persists across
programs; `ctlgen` rarely attaches `*`, mostly to seat0 or every seat,
so a device named for seat1 is on two seats as in multi-seat configs).

### synth: real input devices (`-input` builds)

`synth-input.patch` adds a fuzz-only IPC command, `synth`, in a new file
`sway/commands/synth.c` plus three one-line hooks (it applies to sway master
9bb43093 and builds with `-Dwerror=true`). It creates real,
non-virtual wlroots devices with the `wlr_*_init` interfaces, announces them
on the backend's `new_input` signal like libinput does, and emits
libinput-like event sequences. So the fuzzer reaches what only hardware
reaches: touch, tablet tool and pad, touchpad gestures, lid and tablet-mode
switches, keyboard groups, and through them sway's seatops (move/resize
floating and tiling, down, tablet tool) and its bindings.

```
synth add DEV [map OUTPUT]          (map: ptr/touch only)
synth add tablet|pad intuos|cintiq24hd
synth remove DEV|all                release everything held, then destroy
synth unplug DEV|all                destroy with state held (hot-unplug)
synth reset                         remove all
synth kbd|kbd2 press|release|tap KEY_* [KEY_* ...]      (1-6 keys)
synth ptr|ptr2 move POS | warp POS | rel DX DY | press|release BTN_*
               | click BTN [POS] | drag BTN POS POS2
               | scroll v|h N [wheel|finger|continuous|tilt]
               | swipe|pinch|hold begin F | swipe update DX DY
               | pinch update DX DY SCALE ROT | swipe|pinch|hold end [cancel]
               | swipe F DX DY | pinch F SCALE ROT | hold F
synth touch|touch2 down ID POS | motion ID POS | up|cancel ID|all
               | tap POS | drag POS POS2 | hold POS
synth tablet TOOL in POS | out | move POS | down [POS] | up | tap POS
               | drag POS POS2 | button BTN_STYLUS[2|3] press|release
               | pressure P | distance D | tilt X Y | rotation R
               | slider S | wheel D
synth pad button 0-3 press|release | ring 0 ANGLE|-1 | strip 0 POS|-1
               | mode 0|1 [GROUP]     (cintiq24hd: buttons 0-15, rings 0
                                     and 1, no strip, modes 0-2, groups 0-1)
synth lid|tabletmode on|off|toggle

TOOL = pen eraser brush pencil airbrush mouse lens totem
POS  = X Y | @cursor | @ws[:B] | @output:N[:B]
     | @focused|@view:N|@con:N|@tab:N [:center|content|title
       |border:left|right|top|bottom|corner:tl|tr|bl|br]
B    = center tl tr bl br left right top bottom
POS2 = POS | by DX DY
```

- Devices are created on first use (or by `add`). Their identifiers are
  `0:0:wlfz_synth_KIND_N`, so `input` and `seat` config apply to them.
- Positions are resolved inside sway when the command runs. `@view:N` and
  `@con:N` count views or containers on the visible workspaces in tree
  order, and `@tab:N` counts the siblings of the focus's nearest tabbed or
  stacked ancestor (both modulo the count). `@output:N` counts outputs. The
  geometry is the pending state, which is what sway's own edge and title
  tests use. Absolute device events are mapped back through the device's
  output mapping, so they land on the target.
- Each command is checked against the device state first: no release of an
  unpressed key, no second down on an active touch id, one tool in
  proximity, valid pad indices. A target that does not exist (no views, no
  border, no tabbed parent, no outputs) fails with `synth: ...` and queues
  nothing. A failing command changes nothing.
- Events are queued and emitted from an idle callback, i.e. from the event
  loop like real input, never from inside command execution. Composite
  commands (`tap`, `drag`, `click`, `swipe F ...`) emit a whole sequence,
  with frames and increasing timestamps.
- The name is `synth` because the policy denies `input `. The criteria
  prefix is not allowed. Title regions are spelled `title` because the
  policy denies `bar`.
- Device state persists across programs. Seeds end with `synth reset`.
  Sway exit destroys all devices.

Fuzz `-input` builds with `--ubsan-nonfatal`. sway's `split_titlebar`
(`seatop_move_tiling.c:142`) takes `&con->pending.parent->node` with a
NULL parent whenever a tiling drag passes over the title of a workspace
child, and with fatal UBSan nearly every title drag ends the run
(`synth_ptr_resize_tiling` and `synth_touch_titlebar_drag` do).

`ctlgen.gen_synth` makes sensible sequences, e.g. drags on title, border and
corner targets, touch on tabs, tablet tap and drag, gestures, and paired
binding setup + triggering synth inputs (scroll bindings + scroll, mouse
button bindings + click, key/code bindings + tap, switch and gesture bindings,
weighted toward seat/cursor/focus/tree state changes). `ctl_gen` draws half of
its commands from it, and `ctl_samples` adds 41 synth samples. This happens
only when the build has the patch: `--build *-input`, or a root whose
`build.json` says `synth_input`, or `WLFZ_SWAY_SYNTH=1` (`=0` turns it off).

For `-input` builds, `INPUT_CONFIG` adds a small set of modifier-gated fixed
bindings (including `Mod1+button4` and `--release Mod1+button5` for baseline
scroll-binding press/release coverage) while deliberately leaving bare
unmodified scroll buttons unbound so normal client `wl_pointer.axis` delivery
and tabbed/stacked titlebar scrolling are not shadowed; unmodified scroll
bindings are installed at runtime via `ctl` instead.

## Config variants

Without them every instance runs the same near-empty config, so code that
only runs for a config option (gaps, smart borders, tabbed defaults,
for_window rules, mouse bindings, a second seat, touch mapping, ...)
is never reached. `engine/fuzz.py run --config-variants` boots each
instance with a random set of config profiles from `variants.py`,
appended to the config above:

| profile | sets |
|---|---|
| `bindings` | `bindsym` keys and mouse buttons (`--release`, `--locked`, `--whole-window`, `--border`, `--exclude-titlebar`, `--to-code`, `--no-repeat`, `--inhibited`, `--input-device`, `Group2+`), `bindcode`, `bindswitch` lid and tablet |
| `gestures` | `bindgesture` swipe/pinch/hold with fingers, directions, `--exact`, `--input-device` |
| `nogestures` | no lines: instance.py then leaves out its default `GESTURE_CONFIG` (`bindgesture swipe:3:*`, `pinch`, `hold:3`), which swallow the matching gestures so clients never see them; excludes `gestures`, never drawn at random, added by the engine's `--nogesture-workers` |
| `mouse` | `floating_modifier` (normal/inverse/none), `focus_follows_mouse`, `mouse_warping`, `focus_wrapping`, `focus_on_window_activation`, `tiling_drag`, `tiling_drag_threshold` |
| `layout` | `workspace_layout`, `default_orientation`, `smart_gaps`, `gaps`, `smart_borders`, `hide_edge_borders [--i3]`, `default_[floating_]border`, `titlebar_padding`, `titlebar_border_thickness`, `title_align`, `popup_during_fullscreen`, `show_marks`, `font`, floating size limits, urgency hint, `client.*` colors |
| `rules` | `for_window`, `assign`, `no_focus` on the seeds' app_ids and titles (`wlfz.w0`..`w2`), with `app_id`, `title`, `floating`, `tiling`, `con_mark`, `shell`, `urgent`, `workspace` criteria; `workspace N output ...`, `workspace N gaps`, `workspace_auto_back_and_forth` |
| `input` | `input type:touch map_to_output`/`calibration_matrix`, `type:tablet_tool map_to_output`/`map_to_region`/`map_from_region`/`tool_mode`, `type:pointer` accel, scroll factor, natural scroll, left-handed, `type:keyboard` repeat and xkb layout/options, per-device lines for the synth devices |
| `seats` | `seat seat0 hide_cursor`, `seat * fallback`, grouping, cursor theme size, idle inhibit, shortcuts inhibitor, pointer constraints; a second seat `seat1` with synth devices attached, sometimes next to `seat seat0 attach *` or `seat * attach *` |
| `outputs` | mode, scale, transform, position, subpixel, scale filter for HEADLESS-1 and for outputs `create_output` makes later (HEADLESS-2, -3), `output *` adaptive sync, `max_render_time`, tearing, bit depth |
| `bar` | one-line `bar ID ...` settings, `swaybar_command /bin/true` |
| `modes` | `resize` and `nav` binding modes; `Escape` returns to default |

A variant is `profile:seed` joined by `+`, e.g.
`bindings:412+rules:77+outputs:9`; the seed picks which lines and values
the profile uses. The config is a function of this string alone (for one
wl-fuzzer revision). Each instance gets 1 to 4 profiles (25/30/25/20 %),
drawn from the engine's `--rng-seed` with a per-worker rng of its own.
`gestures` is drawn only where `GESTURE_CONFIG` is added
(non-fatal UBSan or `WLFZ_SWAY_BINDGESTURE=1`).

- Values are those of real configs and hardware: modes up to 2560x1600 at
  rates the ctl allowlist has, the synth devices' identifiers, common
  key combos. Most keys are ones `ctlgen.gen_synth` presses.
- Every command a binding or rule runs is one the ctl policy allows (no
  exec, reload, exit; `modes` bindings only switch to `default`). Profiles
  set disjoint options and repeat no binding of
  `INPUT_CONFIG`/`GESTURE_CONFIG`, so all combinations are valid.
  `tests/test_variants.py` checks all three.
- A finding records its variant (`repro.json`: `variant` and
  `target_spec.variant`; `run.sh`: `--variant V`; `variant.txt`: the
  config lines). Every tool takes `--variant V` (`harness/repro.py`,
  `seeds/tools/validate.py`, `repro_c/verify.py`, `fuzz.py run`), and
  `fuzz.py minimize`/`triage` read it from `repro.json`. With
  `--config-variants`, `worker*/variants.log` lists each boot's variant.

## Tree-state feedback

`engine/fuzz.py run --state-feedback keep|observe` (off by default; see
the top-level README) samples sway's tree with `GET_TREE` on the ctl
transport's IPC connection (`target_checkpoint` in `ctl.c`, when
`$WLFZ_STATE_OUT` names a file): before the first op, after every few
successful `ctl` and `roundtrip` ops (at most 12 per program) and at the
end, while the program's clients are still connected. A tree equal to
the previous sample is written as `=`. `state.py` turns each sample into
features, with no geometry, names, ids, mark names or sibling order:

| feature | contents |
|---|---|
| `G:` | outputs, workspaces, non-empty workspaces, hidden scratchpad windows (bucketed) |
| `D:` | deepest container nesting below a workspace (bucketed), focused node count, any urgent / marked / global fullscreen node |
| `W:` | one workspace's layout and its children two levels down: kind (view, Xwayland view, or container layout), floating, fullscreen 1/2, sticky, scratchpad-owned; at most 2 distinct shapes per level, counts bucketed |
| `S:` | one hidden scratchpad window or container, the same way |
| `F:` | the focus path from the workspace (or `scratch`) to the focused node, plus urgent and marked flags along it, and the input the program holds at that point: a pointer button, touch point, tablet tip, gesture or key pressed by an earlier `synth` op and not released |

The program-start sample's features are dropped: they are state that
earlier programs on the same instance left (outputs, an empty
workspace's layout), not this program's. Seatops are not in `GET_TREE`;
the held input is the closest proxy, and input held by an earlier
program is not seen. `GET_TREE` runs sway's `ipc_json` code inside the
coverage window, so a run with checkpoints has edges one without them
lacks. C reproducers don't take checkpoints.

## Transaction timing

sway applies a layout change as a transaction. Each view whose size
changes gets a configure, and the change is applied once all of them
have acked and committed, or after `txn_timeout` (200 ms,
`handle_timeout`). Changes made meanwhile wait in the next transaction.
Until then the applied (`current`) tree and the scene lag the pending
tree, so hit tests, arranging and teardown can meet containers that have
left it.

The client acks only where a program says so (`req
XS.ack_configure u:$ev:XS.configure.0`) and reads events only at
`roundtrip` and `dispatch`, so a client is exactly as slow as its
program. `engine/fuzz.py run --txn-weight W` (default 0) adds a mutator,
`engine/txngen.py`, that makes one mapped toplevel slow. It resizes the
toplevel's window, lets the configure arrive, makes 1-3 tree changes,
and then the toplevel does one of these:

| form | what the slow client does |
|---|---|
| `late` | waits past the timeout (230 ms of `wait`), then acks the configure it got and commits |
| `latest` | gets a second configure (a focus change) and acks only the newest |
| `never` | never acks and stays connected; its later acks are dropped; half the time it waits past the timeout |
| `commit` | acks at once but commits after the tree changes |

The tree changes are other windows closing (`xdg_toplevel.destroy`, after
their decoration) or their client quitting, siblings that do ack, and
commands from `txncmds.py`: moves, `move scratchpad` and `scratchpad
show`, workspace switches, splits that get reaped (`split v` then `move
left`, and `splitv` / `layout tabbed` / `splitv` as in
swaywm/sway#9443), floating and fullscreen, and on `-input` builds
`synth` clicks, taps and drags. With synth, 30% of snippets also press a
pointer button or touch point before the tree changes and release it
after the resolution. A program with no mapped toplevel first gets two,
on two clients. Every command passes the ctl policy
(`tests/test_txngen.py`). The seeds `txn_slow_ack_other_quits` (the
shape of swaywm/sway#8782) and `txn_slow_ack_reaped_split` (#9443) do the
same by hand.

`proto_input` (`protocmds.py`) gives `engine/protogen.py`
(`--proto-weight`) its input: a touch point, the left pointer button and
tablet tools in, moving and out of proximity, all as `synth` commands
on the windows the flow maps (`@focused`, `@view:N`).

The snippet acks with `$ev!`, once per configure, and turns the
program's other `$ev` acks of the same toplevels into `$ev!` too, so no
serial is acked twice (a protocol error that would end the client).

Only waits cost time. The mutator keeps a program's waits within its
400 ms budget: when a snippet's 230 ms doesn't fit, there is no `late`,
and `never` and `commit` don't wait.

sway's `-D txn-timeout=MS` debug flag would make the timeout cheaper to
cross, but no one runs sway with it. A shorter timeout reaches the same
`handle_timeout` paths as a client slower than 200 ms, so findings would
be real, but each would need re-checking at the default with longer
waits. It isn't used: at a low weight the waits cost little.

## GPU renderers

`--renderer gles2` or `--renderer vulkan` (on every tool that takes a
target spec) runs wlroots' GLES2 or Vulkan renderer instead of pixman,
through the system's Mesa. `gles2` runs on the render node
`$WLFZ_SWAY_RENDER_DEVICE` (default `/dev/dri/renderD128`, as
`WLR_RENDER_DRM_DEVICE`). `vulkan` runs on software lavapipe
(`WLR_RENDERER_FORCE_SOFTWARE=1`, `VK_DRIVER_FILES` set to
`$WLFZ_SWAY_VK_DRIVER_FILES` or `/usr/share/vulkan/icd.d/lvp_icd.json`,
without `WLR_RENDER_DRM_DEVICE`) because RADV in Mesa 25.0 on Polaris
(RX 580) lacks `VK_EXT_image_drm_format_modifier`. repro.json and run.sh
record the renderer, so a finding replays on it. The install is the same,
so the coverage map is too: a GPU campaign can share a corpus with a
pixman one. `execs_by_build` (stats.json) and `hits_by_build.json` name a
GPU worker's build `BUILD+RENDERER`.

- Mesa's shader cache is isolated per worker under
  `$WLFZ_MESA_SHADER_CACHE_DIR/w<worker_id>` (default
  `wlfz-mesa-shader-cache` in the system temp dir, capped at 64M via
  `MESA_SHADER_CACHE_MAX_SIZE`): each worker reuses its warm cache across
  restarts (each instance's HOME is fresh) without racing on a shared
  cache directory.
- libdrm's per-driver libraries (`libdrm_amdgpu`, `_radeon`, `_intel`,
  `_nouveau`) come from the system: sway and wlroots never load them,
  only Mesa does, and the install's instrumented copies trip UBSan inside
  libdrm and add driver edges to the coverage map.
- Mesa is not built with ASan and keeps allocations at exit:
  `lsan-gpu.supp` (`LSAN_OPTIONS`) suppresses those leaks.

## Xwayland

Off by default. It is on for `*-xwl` builds (`build.json` has
`"xwayland": true`) and, for any build with Xwayland compiled in, with
`WLFZ_SWAY_XWAYLAND=1` (`=0` turns it off). Then:

- sway gets `xwayland force`: Xwayland starts with sway. (With `enable`
  it would be started lazily with `-terminate`, exit after the last X
  client, and wlroots does not restart an Xwayland that lived less than
  5 s, so the next programs would have no X server.)
- `WLR_XWAYLAND` points at a wrapper written into the instance dir
  (`xwl.py`). It drops the sanitizer and coverage environment the harness
  gives sway, so Xwayland, which is the system's uninstrumented binary,
  does not load the instrumented libwayland, pixman and libdrm, write into
  the coverage map, or leave `asan.*` files that would be classified as
  sway's. Xwayland's output goes to `xwayland.log`, its starts and exits
  to `xwayland.status`.
- The instance is ready when the X display whose `/tmp/.X<n>-lock` holds
  sway's pid answers and a WM has set `_NET_SUPPORTING_WM_CHECK`.
  Clients get `WLFZ_DISPLAY=:n`.
- A crash of sway is classified as before (wlroots `xwayland/` and sway
  `desktop/xwayland.c` frames are sway's own). If sway is alive but
  Xwayland died, `settle()` says `dead` and `status()` is kind
  `xwayland`, stack_sig `xwayland|<Xwayland's own frames, or its fatal
  error with numbers removed>`, e.g. a protocol error sway posted to
  Xwayland's Wayland connection. These are separate buckets, never sway
  crashes; they need triage to tell an Xwayland bug from a sway/wlroots
  one.
- The engine generates `x11` ops (`engine/x11gen.py`, weight
  `--x11-weight`, default 6) and loads `seeds-xwl/` next to the other
  seeds. The generator covers windows of every kind (normal, dialog,
  override-redirect popup, child, InputOnly), every property wlroots' XWM
  reads (`WM_NAME`, `_NET_WM_NAME`, `WM_CLASS`, `WM_WINDOW_ROLE`,
  `_NET_STARTUP_ID`, `_NET_WM_PID`, `WM_TRANSIENT_FOR`,
  `_NET_WM_WINDOW_TYPE`, `WM_PROTOCOLS`, `_NET_WM_STATE`, `WM_HINTS`,
  `WM_NORMAL_HINTS`, `_MOTIF_WM_HINTS`, `_NET_WM_STRUT_PARTIAL`,
  `_NET_WM_WINDOW_OPACITY`, `_NET_WM_ICON`) and their deletion, the EWMH
  client messages (`_NET_WM_STATE`, `_NET_WM_MOVERESIZE`,
  `_NET_ACTIVE_WINDOW`, `_NET_CLOSE_WINDOW`, `WM_CHANGE_STATE`,
  `_NET_STARTUP_INFO`, ping replies, and forged `WL_SURFACE_ID` /
  `WL_SURFACE_SERIAL`), configure requests, focus, reparenting and
  selections. Values are what an X client can send: X11's own CARD16 and
  INT16 ranges, mostly ordinary ones.
- `fuzz.py run --x11-workers N` runs Xwayland on workers 0..N-1 only:
  they boot `BUILD-xwl` (`x11_build`), which must be installed like any
  build, e.g. `inst-asan-input-xwl`, and be the same sway binary as
  `BUILD` (all workers share one coverage map). Except for `planted*`, a
  build whose wlroots already has Xwayland compiled in
  (`WLR_HAS_XWAYLAND` in `wlr/config.h`) is the same binary as its `-xwl`
  build, so its install may be linked under that name.
- `--x11-input` (off by default; without it the generated x11 ops are
  the same as before it existed) adds what X clients do with input: key
  and pointer event masks, `focus` with each revert mode, keyboard and
  pointer grabs (also on the root, as dmenu does), `ungrab`, `select` and
  pointer `warp`, and override-redirect menus without a window type that
  take the focus and grab the keyboard. Keys and clicks come from the
  `synth` ctl commands of `-input` builds.
- `--x11-kill` (off by default; without it the generated x11 ops are the
  same as before it existed) makes the X server die while X toplevels
  are mapped, as when Xwayland crashes under a user's open X windows:
  `x11 killserver segv|kill` signals the instance's
  Xwayland, `x11 killwm X` is an X client's XKillClient on the window
  manager (Xwayland, started with `-terminate`, exits once the program's
  X clients are gone). wlroots restarts an Xwayland that lived more than
  5 s, and the program goes on with new X clients on the restarted one.
  It also kills the program's own X clients (`x11 killclient X W`: an
  XKillClient by xkill, by another client or by the client itself),
  which then usually start again. Pass `--seeds targets/sway/seeds-xwl-kill` too (two seeds: two
  toplevels, the newer one focused, then each kill). To keep this
  working:
  - The client skips a kill of an Xwayland younger than 6.1 s
    (`x11_server_young`: it would not come back). A replay (anything but
    the fuzzing loop's first run of a program: the novelty re-run,
    confirmation and minimization boots, `cmin`, `harness/repro.py`)
    first waits until Xwayland is that old (`before_client`), so the
    op runs as it did while fuzzing.
  - The ops write `kill WRAPPER PID` / `killwm WRAPPER PID` to
    `xwayland.status` (the client's `WLFZ_XWL_STATUS`) before acting.
    That Xwayland's exit (after killwm: with status 0) is not an
    `xwayland` finding; a later death is classified from its own
    Xwayland's output (the wrapper marks each start in `xwayland.log`).
  - After such a program the instance waits (3 s at most) until the
    restarted Xwayland is managed (a WM owns `WM_S0`); if it is not, the
    engine reboots the instance (`needs_restart`, `target_restarts` in
    `stats.json`), which is not a finding.
  - `stats.json` counts kills done (`x11_kills`), skipped as too young
    (`x11_kills_young`), servers back within the op (`x11_kills_back`)
    and client kills (`x11_kills_client`).
- `--x11-struct` (off by default; without it the generated x11 ops are
  the same as before it existed) adds window-structure sequences of real
  X clients, where window manager bugs tend to be: WM_NORMAL_HINTS
  (terminal cells, fixed-size dialogs, minimum and maximum sizes,
  aspect) and ConfigureRequests in and out of them, before and after
  map; storms of ConfigureRequests around unmap/map; override-redirect
  changes (`x11 attr W or=0|1`) followed by a remap or a configure;
  reparenting of one client's window into another's (`x11 reparent ...
  by=X [save]`: tabbed, Qt containers, `xterm -into`) and back to the
  root, or the embedder dying with it in its save-set; and XEmbed tray
  icons docking in a client that owns `_NET_SYSTEM_TRAY_S0`, then
  withdrawn, destroyed, or back on the root when the tray goes. Seeds:
  `seeds-xwl/xwl_tray_dock`, `xwl_adopt_release`, `xwl_or_flip`.
- `--x11-xfer` (off by default; without it the generated programs are
  the same as before it existed, `engine/test_flags_off.py`; needs
  `--proto-weight` and an `-input` build) adds protocol flows that move
  data across Xwayland's selection bridges as slow and dying clients
  do (`engine/protogen.py`: `xfer`, `xnodrag`, `xseat`): X owners that
  stop answering or exit after K INCR chunks (`selown ... stall=K` /
  `exit=K`), give up the selection, destroy their window or close
  mid-transfer; Wayland readers that read their pipe only later
  (`h:pipe_w_slow` until `drain`); X requestors reading from a child
  window, CLIPBOARD and PRIMARY on one window, retitled mid-transfer,
  or gone before the end; a Wayland drag without a source right after
  an X window had the focus; and two seats (`seat seat1 attach`, the
  second pointer clicking an X window) with a data-control client
  reading each seat's selection (`wl_seat@1`), the owner closing or,
  with `--x11-kill`, the X server dying. These programs carry
  `xfercheck`, so the client checks their transfers and `--state-checks`
  reports `xfer:short`, `xfer:noeof`, `xfer:fd_leak_recv`,
  `xfer:fd_leak_send` and `xfer:xwin_leak` (checks `xfer_*`; see the
  client README). Seeds:
  `seeds-xwl-xfer` (`tests/test_xwl_live.py xfer`).
- `sweeps/gen_sweep.py --x11` adds X states (an override-redirect window
  holding the keyboard over a layout or on an empty workspace, a menu, a
  managed X window, a locked session over a grabbing window) and X
  sequences (activate, lock, map while locked, unmap, ungrab, pointer
  grab, click, warp, destroy while grabbed). x0 logs its events (`x11 log`), so
  results show which X window got which key.

`tests/test_xwl_live.py seeds|kill|killops|planted` checks the seeds
(each has a positive check: `[criteria] mark` ctl commands that must
match or fail, expected X events, `getprop`/`getgeom` reads), the
attribution of an Xwayland killed with SIGSEGV, the kill ops (the
`seeds-xwl-kill` seeds as replays: sway restarts Xwayland, no finding,
the next program gets a managed Xwayland; skipped on a young one), and
the planted X1 bug.

## Builds

`build.sh VARIANT SWAY_SRC` installs to `build/inst-VARIANT/opt/sway`
(`$WLFZ_SWAY_BUILDS` moves `build/`):

| build | what |
|---|---|
| `asan` | sway + wlroots, libwayland, libxkbcommon, libdrm, pixman: `-fsanitize=address,undefined,float-cast-overflow -fno-omit-frame-pointer -fsanitize-coverage=trace-pc` (pixman without trace-pc), every DSO links `libcov_shim.so` |
| `planted` | same + `planted.patch` (only `sway/desktop/xdg_shell.c`) |
| `plain` | no coverage, no sanitizers, for triage |
| `asan-input`, `planted-input`, `plain-input` | the same + `synth-input.patch` (see synth above) |
| `*-ndebug` (`asan-ndebug`, `asan-input-ndebug`, ...) | the same with `-Db_ndebug=true` (and `-Dwlroots:tests=false`) for sway and every subproject, as distributions ship sway; see [Release builds](#release-builds-ndebug) |
| `*-xwl` (`asan-xwl`, `asan-input-xwl`, `planted-xwl`, ...) | the same with `-Dwlroots:xwayland=enabled` (sway follows wlroots); `planted*-xwl` adds `planted-xwl.patch`; instances run Xwayland |

`WLFZ_SWAY_FLOAT_SAN` is the `-fsanitize=` list of UBSan's float checks
for the sanitized builds: `float-cast-overflow` by default (GCC's
`-fsanitize=undefined` leaves it out, so a NaN converted to int went
unreported), empty for none. `float-divide-by-zero` is noisy: sway and
wlroots divide floats by zero on purpose in several places. A build dir
set up with other float checks is set up again.

Patched variants build from a copy of the source, `build/src-VARIANT/sway-src`,
which is redone when a patch's sha256 changes. Every install records its
variant, source, sway revision and patches (name + sha256) in
`opt/sway/share/wlfz/build.json`. `instance.py` reads this file to tell a
synth build. For crash triage of a program that uses `synth`, replay it on
`plain-input` or `asan-input`.

`-input` instances get extra config so that synthetic input reaches
bindings and mod+drag: `floating_modifier Mod4 normal`, a few `bindsym`
(plain, `--release`, `--whole-window`, `--border`, `--locked`) and
`bindcode`, and `bindswitch` for lid and tablet mode, all bound to `nop`
or tree commands. The `bindgesture` lines are added only when UBSan is
non-fatal (or with `WLFZ_SWAY_BINDGESTURE=1`). The reason: every gesture
that sway tracks ends in `gesture_to_string`, which shifts an `int` 1 by 31
(`common/gesture.c:137`, a UBSan report on every 3-finger gesture), so with
halt_on_error each such gesture would end the run.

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

### Release builds (NDEBUG)

Distributions build sway with `NDEBUG` (e.g. `-Db_ndebug=true`), and then
a failed assertion is not where the run ends:

- `assert()` in sway and wlroots (about 1300 lines in wlroots) is
  compiled out: the condition is not even evaluated.
- `sway_assert(COND, ...)` is not compiled out. `_sway_assert`
  (`common/log.c`) still logs `[ERROR] [FILE:LINE] FUNC:MESSAGE` and
  returns false; only its `raise(SIGABRT)` is under `#ifndef NDEBUG`. The
  caller goes on with its fallback, often a NULL return.
- ASan and UBSan are unaffected. `--ubsan-nonfatal` (UBSan
  `halt_on_error=0`) is a separate switch: on an `-ndebug` build, a NULL
  that a `sway_assert` let through is often a UBSan "member access within
  null pointer" site first (non-fatal: recorded under `ubsan/`) and an
  ASan SEGV next (the crash bucket).

So an asserting build stops at the first broken invariant, and a crash
that users of a release build hit past it never shows up.
`fuzz.py run --ndebug-workers K` runs K workers on `BUILD-ndebug`
(`ndebug_build`), e.g. `asan-input-ndebug` next to `asan-input`, built
from the same source. When combined with `--build-mix`, each slot's
`BUILD-ndebug` gets its own `<slot>-ndebug` coverage virgin map and adds
rate-capped programs to the shared corpus (`--ndebug-max-rate-ratio`);
without `--build-mix`, it runs without coverage and reads the corpus
only.

Triage: a bucket found on an `-ndebug` build (`repro.json` `build`,
`hits_by_build.json`) is release-only when it does not reproduce with
`--build` set to the asserting build. If that replay aborts in an
assertion (kind `assert`: `_sway_assert`, or `Assertion ... failed`)
that the `-ndebug` crash's stack or log passes (`[ERROR] [FILE:LINE]
FUNC:` before the crash in `report.txt`), it is a "past the assert"
finding: the assertion names the broken invariant, and the `-ndebug`
crash is what users hit. When the crash is in the assertion's own
frames, both share one bucket (same `stack_sig`): `hits_by_build.json`
then shows kind `assert` on the asserting build and e.g. `asan` on the
`-ndebug` one. Example: `assert(sway_keyboard)` in
`seat_keyboard_notify_enter` (`sway/input/seat.c`) aborts; on the
`-ndebug` build the same programs give a UBSan "member access within
null pointer" and an ASan SEGV two lines later.
A tripped assertion no longer ends the instance, so the crash can come
several programs later; replay an unconfirmed `-ndebug` bucket from its
`orig/` programs.

### Planted bugs (validation only)

- **P1**: toplevel title exactly `WLFZ_PLANTED_P1` -> 1-byte heap-buffer-overflow
  (`malloc(len)` + `memcpy(len+1)`). Checked in sway's `set_title` handler
  (mapped toplevel) **and** in `handle_map` (title set before map), because
  sway only attaches its set_title listener at map time.
- **P2**: any commit of an xdg_toplevel-role surface whose current buffer
  scale is 7 -> NULL member store. UBSan (`-fsanitize=null`) catches it first,
  so it is reported as kind `ubsan`.
- **X1** (`planted-xwl.patch`, `planted*-xwl` builds): an X11 window title
  (`WM_NAME` or `_NET_WM_NAME`) of exactly `WLFZ_PLANTED_X1` -> the same
  1-byte heap-buffer-overflow as P1, in sway's `handle_set_title` for
  Xwayland views and in `handle_map`.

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
- `tests/test_state.py`: tree-state features (`state.py`) on synthetic
  trees and checkpoint files (no compositor).
- `tests/test_variants.py`: config variants without a compositor
  (determinism, ctl policy, disjoint options, no overwritten bindings).
- `tests/test_ctlgen.py`: every generated ctl command (`ctlgen.py` and
  `ctlgen_cov.py`) and sample passes the ctl policy, the generator reaches
  output unplug and `reload`, and chain/deny cases are checked.
- `tests/test_variants_live.py [--build B | --root P]`: each profile and
  random combinations pass `sway -C` and start with no new error,
  warning or overwritten-binding line in the `-d` log.
- `tests/selftest.py ubsan|classify|kinds|seeds|coverage|perf|repro [--build B]`:
  harness checks against real builds.
- `tests/test_ubsan_live.py CRASHES_DIR`: non-fatal UBSan on the asan build,
  using three recorded crash buckets.
- `tests/test_startup_sweep.py`: the startup sweep's condition table,
  socket discovery, and that its buckets load with `--known` (no compositor).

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
  effect (meson 1.7), so builds before `cc-nocov-pixman` instrumented pixman
  too: 18480 trace-pc sites, ~935 extra edges of rendering noise whose hit
  counts follow buffer sizes and damage, and ~12 MB RSS. `build.sh` now
  compiles pixman through `cc-nocov-pixman`, which drops trace-pc for
  pixman's objects only (ASan and UBSan stay). For such older builds,
  `uninstrumented_pixman=True` loads the plain build's libpixman instead.

## Seeds

`seeds/` holds the 32 valid programs that use `ctl` (generated by
`seeds/gen.py` from `seeds/gen_sway.py` here, with the shared
`seeds/gen/lib.py`); `engine/fuzz.py run --target sway` loads them by
default next to the generic `seeds/`. The 8 `synth_*` seeds and
`txn_slow_ack_reaped_split` need an `-input` build (on other builds their
synth commands just fail). The `synth_*` ones cover
touch on titles and tabs, `move_tiling`, `resize_tiling`, `move_floating`
and `resize_floating` by pointer, touch and Super+drag, touch delivery to a
`wl_touch` client, a touchscreen mapped to an output that is disabled
mid-touch, a tablet tool and pad on a tablet-v2 client, gestures on a
pointer-gestures client, switches, keyboard grouping, devices removed or
unplugged while they hold state, and a fullscreen window on another output
moved by criteria to the focused workspace
(`synth_kbd_fullscreen_move_current`, which keeps its keyboard for the
`kbd_focus_mismatch` check at the checkpoint).

Outputs made with `create_output` persist for the life of the instance
(HEADLESS-2, -3, ...) unless unplugged (at most 4 between programs), so
`wl_output@1` and `zwlr_output_head_v1_1`
may be a different output in later cases.

Validation of all 152 seeds (before the 7 `synth_*` seeds were added)
against plain sway master (`seeds/tools/validate.py --target sway --build
plain`):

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

## State checks

`statecheck.py` holds the invariants the engine's `--state-checks` and
`repro.py --state-checks` check, and the sweep's `tree_check`. It reads
`GET_TREE`, `GET_WORKSPACES` and `GET_SEATS` once and reports each
violated invariant as `kind:name(detail)`, e.g.
`tree:container_left(view,ws)`. Some checks are the client's: input
to a client while another one's session lock is in effect (`lock_leak`;
`lock_leaks` in the client's result) is a `lock:leak(EVENT)` violation,
and in a program with `xfercheck` a data transfer fault (`xfer_short`,
`xfer_noeof`, `xfer_fd_leak_recv`, `xfer_fd_leak_send`,
`xfer_xwin_leak`; `xfer.faults`) is an
`xfer:FAULT` one. The detail never holds ids, names or
geometry: the engine buckets by the whole string. `CHECKS` lists them
with what each one means; `--state-checks` takes their names (`all`,
`default`, `none`, `a,b`, or `default,-a`).

Each check holds on a correct sway in any state a program can leave:

- `GET_TREE` reports pending state, and a node's `focus` list is the
  default seat's focus stack. Every node is on it from creation
  (`handle_new_node`), so a child missing from its parent's list is a
  broken link, not a node never focused.
- A `rect` is the container's size less its title bars (every sibling's
  in a stacked parent); `floating_size` adds them back.
- An empty, hidden workspace is a leak only if no seat keeps it
  (`workspace_consider_destroy`). `GET_SEATS` reports focus 0 when the
  seat's focus is not a node (a session lock, a layer surface or an
  unmanaged Xwayland surface), so the default seat's kept workspace is
  read from the tree's focus lists; for any other seat in that state
  the check is skipped. An output's active workspace (and
  `GET_WORKSPACES` `visible`) is the *current* seat's, which is
  whichever seat ran the last command: a binding run from another
  seat's device leaves it on that seat. With several outputs a seat may
  keep an empty workspace as its active one on an output it doesn't
  focus, which IPC doesn't show, so with several seats and several
  outputs the check is skipped.
- Hidden scratchpad containers may be fullscreen, one per container
  (`disable_hidden_fullscreen_workspace`), and a seat may focus one
  that is global fullscreen.

- sway's IPC replies and events must be JSON (RFC 8259). Python's
  `json` takes `NaN`, `Infinity` and `-Infinity`, which json-c writes for
  a non-finite double and which IPC clients in other languages reject, so
  every reply the target reads (`instance.ipc_request`, `ipcsub.py`,
  `state.py`) goes through `statecheck.loads`: the value still parses,
  and the field holding it is reported, `ipc:invalid_json(percent)`. A
  non-finite `percent` is how a NaN size shows (swaywm/sway#7076: a 0/0
  width fraction from `resize` behind a fullscreen window spreads to
  every sibling, whose rects become INT_MIN). A reply that doesn't parse
  at all is `ipc:invalid_json(syntax)`, and bytes that aren't UTF-8 (a
  client's title passed through) `ipc:invalid_utf8`.
- Geometry is checked only where sway lays it out. `rect_range`: no
  `rect` coordinate or size reaches 2^30 (real outputs and the fuzzer's
  commands stay below 10^6), and none is INT_MIN (a NaN or an
  overflowing double converted to int), the only check inside a
  floating container, which may be as large as its client asks
  (`floating_maximum_size -1 x -1`); a node with a non-finite `percent`
  is `invalid_json` instead. `percent_range` and `percent_sum`: `percent` is
  (width / parent width) * (height / parent height) of the pending
  sizes, so a laid-out tiled container is within [0, 1] and a split's
  children add up to at most 1. `layout_tiling` checks that `splith`/`splitv`
  children stay ordered, non-overlapping, and aligned on the cross axis
  with consistent gaps; `layout_bounds` checks that tiled views stay within
  their workspace; `window_rect_bounds` checks that each view's
  `window_rect` fits within its container `rect`. `for_window_size` and
  `ctl_resize_size` check floating container sizes against expected sizes
  from config `for_window ... resize set` rules and the last `ctl`
  `resize set` command (accounting for SSD decoration height and
  floating min/max clamps). None of these geometry checks run on tiling
  behind a fullscreen container (`arrange_workspace` skips it), on a
  powered-off output (`arrange_output` skips it), while any container is
  global fullscreen (`arrange_root` lays out only that one), or for a
  size <= 0.
- Keyboard-focus delivery (`focus_leak`): on `-input` builds, when a
  checkpoint has an unambiguous focused `xdg_shell` view without active
  grabs or session locks, the harness taps `KEY_F20` and verifies no other
  client receives it (`focus:leak(APP_ID)`).
- Keyboard-focus state (`kbd_focus_mismatch`): at the checkpoint the
  harness reads `GET_SEATS`/`GET_TREE`, then the client syncs every
  connection and reports which surface each of its keyboards holds (the
  last `wl_keyboard.enter` without a `leave`, a popup or subsurface
  counted as its toplevel) and every live toplevel's app_id and title
  (`kbd` in its result). A view of the client that sway focuses must be
  the one holding the keyboard (`kbd:focus_mismatch(no_enter)`,
  `(other_view)`), and a view holding it must be sway's focus
  (`(other_view)`, or `(held_ws)` / `(held_con)` when sway focuses a
  workspace or a split container): e.g. `seat_set_raw_focus` changes
  sway's focus without telling the wlroots seat. Views are
  matched by (app_id, title), only where that pair is unique among the
  client's toplevels and the tree's views of the client's pid (and ASCII:
  the client escapes each byte). Skipped: a session lock in the program
  or possibly left by an earlier one (the lock surface holds the
  keyboard while sway's focus stays on a view), several seats when a
  keyboard's `wl_seat` did not send its name (only seat0 is checked), a seat
  focus that is not a node (a layer surface holds the keyboard, or
  nothing does), an override-redirect X11
  window in the program (`x11 create ... or`, `x11 attr W or=1`: when it
  maps or asks to be activated, sway gives it the keyboard with
  `seat_set_focus_surface` and keeps its focus on the view), sway focusing another
  client's view or an Xwayland one, no output, an `xdg_popup.grab` in
  the program (the grab drops enters, `xdg_keyboard_grab_enter`, and
  nothing resends them when it ends), a layer or lock surface held,
  more surfaces than the client tracks, and a focus
  that moved while the harness read it (an enter or leave during the
  client's sync). Only keyboards that can be trusted count: live, on a
  connection that is not dead, made while the seat had a keyboard (their
  keymap came before the next sync's done, so a focused client got its
  enter then, `seat_client_create_keyboard`), of seat0, with the
  keyboard capability, on a connection without `raw`/`rawreq` (whose
  toplevels are left out too, so their views match nothing).
  `targets/sway/sweeps/run.py --kbd` runs it on
  sweep programs made with `gen_sweep.py --keep-devices`.
- Keymap delivery (`kbd_keymap_stale`): a seat's clients must get each
  keymap its keyboard takes. The client checks after each roundtrip
  that every live `wl_keyboard` of a virtual keyboard's seat last got
  a keymap of the format that virtual keyboard last uploaded (`keymap`
  in its result, see client/README.md). That holds only while the
  virtual keyboard is the seat's keyboard, so the check is limited to
  programs where it is the only one: exactly one virtual keyboard made,
  no `raw`/`rawreq`, no other keyboard device on any seat in the
  checkpoint's `GET_SEATS`, and no `ctl` that adds, removes, moves or
  reconfigures input devices (`synth kbd|kbd2|add|reset|remove|unplug`,
  `seat`, `input`, `reload`). sway makes a keyboard the seat's keyboard
  on its keys and modifiers, and on configure only when the seat has
  none, and one removed hands over only to a keyboard with a keymap
  (`sway_keyboard_destroy`). On an instance where an earlier program's
  focus probe or `synth` left a keyboard, the check does not apply.
  Findings: `kbd:keymap_stale(no_keymap)` (a keyboard kept an XKB
  keymap after the virtual keyboard uploaded `NO_KEYMAP`) and
  `kbd:keymap_stale(xkb)`. The generic seed
  `virtual_keyboard_keymap_switch` and the `vkmap` flow
  (`--proto-weight`) keep a keyboard live across such switches.
- Frame-callback liveness (`frame_stuck`, `frame_hidden_done`): tracks
  per-surface `wl_surface.frame` callbacks committed with damage and a
  valid buffer; flags `frame:stuck` when a visible, unoccluded view does
  not receive `wl_callback.done` after the checkpoint drain, and
  `frame:hidden_done` when a view settled in the scratchpad (> 250 ms
  after the last `ctl`, past sway's 200 ms transaction timeout) still
  receives `done` for a callback committed after hiding.
- Invalid enum conformance (`invalid_enum`): `wlfz-client` checks every
  request argument with a protocol `enum` attribute (non-bitfield values
  and bitfield masks, respecting per-entry `since` for the bound version)
  and reports `enum:<interface>.<request>.<arg>` when the client survives
  the next roundtrip without a protocol error (excluding inert objects,
  tainted connections, and a small spec allowlist). Findings record the
  accepted value, bound version, and whether the value surfaced in IPC
  (`GET_TREE` / `GET_WORKSPACES` / `GET_SEATS`) in `repro.json` and
  `report.txt`. The mutator deliberately synthesizes invalid enum values
  (just-out-of-range, future-version entries, unknown bitfield bits, and
  random u32) at a modest rate on all workers.

Not checked: a tiled container with a negative size. Tabs or stacks
nested in too little space give one, and sway clamps the view
(`view_autoconfigure`).

Replaying a campaign corpus (9,607 programs, 200 per instance) on a
recent build gave one violation: an empty hidden workspace that a
transient seat had focused is left after the seat goes away.

## Sweeps

`sweeps/` holds a layout-state x input-sequence sweep for `-input`
builds; see `sweeps/README.md`.

## Startup sweep

Campaigns always start sway in a working environment, leaving startup,
error-refusal, and teardown paths unexercised. `startup_sweep.py`
starts one fresh sway per condition and buckets what breaks.

```sh
targets/sway/startup_sweep.py --build asan-input --out DIR --jobs 4
targets/sway/startup_sweep.py --root PREFIX --out DIR --only a,b,xwl_*
targets/sway/startup_sweep.py --list
```

- **Conditions**: `XDG_RUNTIME_DIR` (unset/missing/ro/file/root/`0755`/long),
  Wayland display (taken, `wayland-0..32` locked, stale, nested + outer exit),
  `SWAYSOCK` (missing/ro dir, existing file), XKB (missing/empty root, bad
  layout/variant/rules/options/`xkb_file`), config & `-C` (missing/dir/empty,
  include cycles, bad `output`/commands/blocks, failing `exec`), exit races
  (`SIGTERM`/`SIGINT`/IPC `exit` at 0..2 s, subscriber, config errors), and
  Xwayland (`force`/`enable` with missing/failing/crashing/hung binaries).
- **Findings**: sway's own ASan/assert, non-fatal UBSan sites, unexpected
  signals, and startup/exit hangs (gdb-sampled), confirmed by one re-run.
  Clean non-zero exits are expected refusals, not findings; child reports
  (`swaymsg`, `swaynag`, `swaybar`) are counted only in `results.jsonl`.
- **Output**: engine format (`crashes/`, `hangs/`, `ubsan/`, `run.sh`,
  usable with `--known`). `repro.json` has no programs and records
  `condition`/`conditions`; `results.jsonl` records `reached` and
  `self_exit`; `logs/` keeps each sway log.

**Results** (111 conditions, 4 jobs on an ASan+UBSan build with
Xwayland): 3 confirmed buckets — `wlr_backend_finish` assert on
`rt_missing`/`rt_ro`/`rt_file`/`rt_root_ro`/`wl_locked` (no Wayland socket,
backend destroyed with `new_output` listener attached); ASan SEGV in
`ipc_has_event_listeners|ipc_event_shutdown|sway_terminate` on
`xkb_root_empty_validate` (`sway_abort` before `ipc_init`, sway #8583);
and a hang in `xwm_create|xwayland_mark_ready|xserver_handle_ready` on
`xwl_hang_ready` (blocking `xcb_connect_to_fd` in the event loop,
`SIGTERM` unhandled). Nested sway stays up when the outer sway exits;
everything else exited cleanly.

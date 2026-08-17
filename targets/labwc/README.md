# labwc target

Fuzzes [labwc](https://github.com/labwc/labwc) (and with it wlroots,
libwayland-server, libxkbcommon, libdrm and pixman) on wlroots' headless
backend with the pixman renderer. labwc is a second wlroots compositor:
its code paths reach wlroots in ways sway's do not, and running it checks
that nothing outside `targets/` knows sway.

```
targets/labwc/build.sh asan ~/src/labwc [~/src/wlroots]   # also: plain, asan-NAME
make -C client TARGET=labwc
engine/fuzz.py run --target labwc --build asan --out out/run1 --workers 4
```

The fuzzer treats this as a protocol-only target: there is no `ctl` (see
below), so the engine inserts no ctl ops, and the `ctl` lines of programs
written for other targets are skipped (`skip:ctl_unavailable`).

## What is labwc-specific

| piece | file |
|---|---|
| launcher: config dir (`-C`), `WLR_*` env, readiness and liveness via a `wl_display.sync` round trip (the harness default) | `instance.py` |
| config: keybinds and a root menu with user actions only | `config/rc.xml`, `config/menu.xml` |
| crash rules: labwc and wlroots frames are "ours", `labwc-src/` prefix | `instance.py` (`RULES`) |
| `ctl`: none, every op is `skip:ctl_unavailable` | `ctl.c` |
| advertised globals | `globals.txt` |
| builds | `build.sh`, `wlroots-0.21.patch` |

Every instance gets the env `WLR_BACKENDS=headless WLR_RENDERER=pixman
WLR_LIBINPUT_NO_DEVICES=1`, `LABWC_UPDATE_ACTIVATION_ENV=0` (labwc would
otherwise run `dbus-update-activation-environment` and `systemctl` when it
finds a session bus) and an empty `XDG_CONFIG_HOME`/`XDG_CONFIG_DIRS`, so
only `config/` is read. The headless backend makes one 1280x720 output,
`HEADLESS-1`; labwc has no output configuration of its own.

`LabwcInstance` kwargs beyond the base class: `build=asan|plain[-NAME]` or
`root=PREFIX`.

### Config

labwc acts on keys and pointer buttons itself, so a client with
`zwp_virtual_keyboard_v1` or `zwlr_virtual_pointer_v1` drives labwc's
window management the way a user does. The config makes that safe and
useful:

- `rc.xml` defines its own `<keyboard>` section, which replaces labwc's
  default keybinds: those `Execute` programs (a terminal, a launcher,
  `amixer`, `brightnessctl`). The 44 keybinds on Alt and Super cover
  window cycling (`NextWindow` with its switcher), the client and root
  menus, maximize, fullscreen, show desktop, snapping to edges and to
  regions, moving and resizing, workspaces, iconify, shade, always on top,
  decorations, outputs (`FocusOutput`, `MoveToOutput`, `VirtualOutputAdd`
  and `VirtualOutputRemove`), the magnifier, tearing, cursor warping and
  `Reconfigure`. None is `Execute`, `Exit` or `Kill` (which would kill the
  fuzzing client's process).
- labwc's default mouse bindings stay (titlebar drag and double click,
  border resize, the titlebar buttons, root and client menus on the
  desktop and window menu button).
- `menu.xml` replaces the default root menu, which has `Exit`, with
  workspace, show desktop, the window list, a submenu with the magnifier,
  `VirtualOutputAdd` and `Reconfigure`. The client menu is labwc's own.
- 4 workspaces (`ext_workspace_v1`), 3 snap regions, cascade placement,
  server-side decorations.

Keybinds match the keysyms of the virtual keyboard's keymap (labwc skips
keycode matching for virtual keyboards).

## No ctl yet

labwc has no IPC socket. Its runtime controls are SIGHUP and `labwc
--reconfigure` (reload the config) and `labwc --exit`; none acts on a
window, an output or the input devices, so the first version of this
target fuzzes the Wayland protocol only, plus what virtual input reaches
through the keybinds and menus above.

A future `ctl` could be one of:

- a fuzz-only patch like sway's `synth-input.patch`: a small Unix socket
  (e.g. `$LABWC_FUZZ_SOCK`) whose commands run labwc actions through
  `actions_run` (every action in `labwc-actions(5)` except `Execute`,
  `Exit` and `Kill`), with the same allowlist mechanism as sway's
  `ctl_policy.c`; plus synthetic real input devices (touch, tablet tool
  and pad, gestures, switches), which a virtual keyboard or pointer cannot
  produce. labwc's tablet code calls `wlr_tablet_tool_create` without
  checking for NULL, as sway did (a totem tool), so that is worth
  reaching;
- SIGHUP between programs with a rewritten `rc.xml` (window rules, theme,
  output-related options), to fuzz `Reconfigure` on live state.

## Builds

`build.sh VARIANT LABWC_SRC [WLROOTS_SRC]` installs to
`build/inst-VARIANT/opt/labwc` (`$WLFZ_LABWC_BUILDS` moves `build/`):

| build | what |
|---|---|
| `asan` | labwc + wlroots, libwayland, libxkbcommon, libdrm, pixman: `-fsanitize=address,undefined -fno-omit-frame-pointer -fsanitize-coverage=trace-pc`, every DSO links `libcov_shim.so` |
| `plain` | no coverage, no sanitizers, for triage |
| `asan-NAME`, `plain-NAME` | the same; the suffix names the wlroots tree given as `WLROOTS_SRC` |

`LABWC_SRC` is a labwc tree with its subprojects set up: `wayland`,
`wayland-protocols`, `libdrm`, `libxkbcommon`, `pixman` and their wraps
(sway's work too), and `wlroots` unless `WLROOTS_SRC` is given. Each
variant builds from a copy, `build/src-VARIANT/labwc-src`, which is redone
when a patch, the labwc tree or the wlroots tree changes, and records them
in `opt/labwc/share/wlfz/build.json`. labwc's build options: no Xwayland,
SVG buttons, icons, labnag, NLS, man pages or systemd units. wlroots is
linked statically into `bin/labwc`, as labwc's meson file asks.

wlroots 0.21: no labwc release builds against wlroots 0.21 yet (labwc
0.20.x and master want 0.20). `wlroots-0.21.patch` ports labwc 0.20.3 to
wlroots 0.21-dev, and `build.sh` applies it when the labwc tree asks for
`wlroots-0.20` and the wlroots tree is 0.21:

- the meson dependency and wrap;
- the `ext_foreign_toplevel_image_capture_source_manager_v1` request
  event and signal (renamed by wlroots MR 5327);
- the version argument of `wlr_xdg_decoration_manager_v1_create` (labwc
  keeps version 1);
- signals that wlroots now emits with NULL data ("types: set wl_signal
  data to NULL when unused"): `wlr_surface.events.destroy` and `.commit`
  and `wlr_pointer_constraint_v1.events.destroy`. labwc 0.20 asserts on
  that data in `handle_focused_surface_destroy` (IME relay),
  `handle_constraint_commit` and the Xwayland `handle_commit`, and takes
  the destroyed constraint from it in `handle_constraint_destroy`; the
  patch drops the asserts and takes the constraint from labwc's own
  struct. Without it, a keyboard-focused surface destroyed
  before its role (e.g. a client killed by a protocol error) trips the
  IME assert, which the first seed run found.

## Seeds

The generic seeds (`seeds/`) are written for sway: tiling, a 1280x800
output, and a `ping` sway sends at toplevel creation. labwc places windows
by cascade on a 1280x720 output with server-side decorations and does not
ping, so on labwc most valid seeds run with a degraded op or two (the
`pong`, a pointer aimed at a fixed spot) and some end early with a wrong
configure serial; they still run as protocol programs.

`seeds/valid/` here holds three programs, made by `seeds/gen_labwc.py`,
that drive labwc's window management through a virtual keyboard and
pointer: every keybind of `config/rc.xml` on two windows; titlebar double
click and drag, border drag, titlebar buttons, the window and root menus
and keyboard navigation in them; `VirtualOutputAdd`/`Remove`,
`FocusOutput`, `MoveToOutput` and workspaces with a layer surface and
`ext_workspace_v1` and output-management clients bound. The keybind
seed waits 50 ms after `ToggleMagnify`: labwc 0.20.3 asserts in
`magnifier_draw` when `ZoomIn` comes before the first magnified frame
(this seed found it).

Validation (`seeds/tools/validate.py --target labwc`, fresh labwc per
seed, `asan` and `asan-merge` builds alike):

| seeds | labwc alive | client rc 0 | protocol error | fully clean |
|---|---|---|---|---|
| 55 generic valid | 55 | 55 | 8 (wrong configure serial: 5, others: 3) | 10 |
| 75 generic invalid | 75 | 75 | 69 | - |
| 3 labwc valid | 3 | 3 | 0 | 0 (the `pong`, stale acks) |

`invalid/virtual_keyboard_bad_keymaps.wlfz` does not hit wlroots' keymap
SIGBUS on labwc (nor on sway with this client: it depends on what follows
the mapping); the reproducer of that bug does, see "Validation".

## Validation

The reproducers of the wlroots bugs found on sway, run on labwc (`asan`:
wlroots base, `asan-merge`: wlroots with the fixes):

| wlroots bug | asan | stack_sig on labwc | asan-merge |
|---|---|---|---|
| xdg-popup double grab | asan heap-use-after-free | `reset_xdg_popup\|destroy_xdg_popup\|destroy_xdg_surface_role_object` | clean |
| xdg-popup reposition before initial commit | assert | `wlr_xdg_surface_schedule_configure\|xdg_popup_handle_reposition\|main` | clean |
| virtual-keyboard keymap size | asan BUS | `virtual_keyboard_keymap\|main` | clean |
| xdg-positioner overflow (2 programs) | ubsan | `wlr_xdg_positioner_rules_get_geometry\|xdg_popup_handle_reposition\|main`, `...\|create_xdg_popup\|main` | clean |
| surface geometry overflow | ubsan | `wlr_box_intersection\|update_geometry\|xdg_surface_role_commit` | clean |
| layer-shell margin overflow | ubsan | `wlr_scene_layer_surface_v1_configure\|arrange_one_layer\|layers_arrange` | clean |
| virtual-pointer axis_discrete overflow | ubsan | `virtual_pointer_axis_discrete\|virtual_pointer_axis_discrete\|main` | clean |
| screencopy region overflow | ubsan | `pixel_format_info_min_stride\|capture_output\|manager_handle_capture_output_region` | clean |
| xdg-toplevel inert seat | clean (needs sway's interactive move/resize) | | clean |
| scene output limit | clean (its program is `create_output` ctl ops) | | clean |

The signatures are sway's, except below the wlroots frames
(labwc's `arrange_one_layer` in place of sway's `arrange_surface`).
`tests/test_classify.py` checks the rules on recorded labwc reports.

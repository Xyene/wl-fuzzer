# Seed corpus

55 valid + 75 invalid `.wlfz` programs that use only Wayland protocol
requests, so they run against any compositor. Programs that also drive a
compositor through `ctl` live with their target (for sway:
`targets/sway/seeds/`).

```
seeds/valid/*.wlfz      protocol-correct scenarios: no protocol errors expected
seeds/invalid/*.wlfz    deliberate protocol violations; each should end in a clean
                        protocol error on the offending client (several use c0..c3,
                        one error per client); the compositor must survive
seeds/meta.json         per seed: desc, `# expect:` events, ifaces bound, persistent state,
                        allow_errors, expected error interfaces (invalid)
seeds/gen/              generator (gen.py + lib.py + gen_valid.py + gen_invalid.py) and
                        lint.py (static check against client/build/protocols.json)
seeds/tools/            validate.py (boot the compositor, run, check alive/errors/expects),
                        fixacks.py (prunes speculative acks, see below)
```

## Conventions

- Every seed starts with `# wlfz v1`, a description line, and optionally
  `# expect: iface.event ...` (events the scenario is meant to reach; validate.py
  checks them in `--trace`) and `# PERSISTENT: ...`.
- Names are client-prefixed (`c0_comp`, `c1_seat`, ...); toplevel `wN` owns
  `wN_xs`, `wN_t`, `wN_buf`. App ids are `wlfz.<name>`, so a target's `ctl`
  commands can select them.
- Globals are bound at the versions in `gen/lib.py` (`GV`), clamped by `bind`
  to what the compositor advertises (`bind!` only in invalid seeds).
- Configures are acked with `$ev:<xdg_surface>.configure.0` (or the layer/lock
  equivalents), never `$serial`. Acking an already acked serial is a protocol
  error, so the generator emits an ack after every step that might configure and
  `tools/fixacks.py` deletes those the compositor rejects. If you regenerate,
  rerun fixacks against your target.
- Input: a headless compositor usually has no input devices, and
  `wl_seat.get_pointer/keyboard` is then a protocol error. Seeds that need
  input create `zwlr_virtual_pointer_v1` + `zwp_virtual_keyboard_v1`
  (`h:keymap u:$keymap_size`) first. `get_touch` is always an error (invalid seed).
- Geometry assumes one 1280x800 output. Pointer seeds aim at (150,120) and
  (790,120), the first two side-by-side tiles of a tiling layout. `move_abs` =
  absolute warp + a 1px relative nudge. Seeds that click or drag into windows
  use full-output buffers (`cover=True`) and then `settle()`, which acks and
  commits the re-layout configures.
- Server-created objects are referenced by auto-name `IFACE_K`. These are
  first-creator-wins across clients. Where another client can create the
  same interface first, seeds use the per-client alias `cN_IFACE_K`, and
  keep that client's own creation order fixed. A request can't target an
  object from an event (`o:$ev:...` is only an argument), so the DnD seed
  sets no selection until the drop: a keyboard focus change during the
  drag then sends c1 no selection offer, and `c1_wl_data_offer_0` is the
  offer of the drag's enter.
- `xdg_toplevel_buffer_scale.wlfz` (and `kitchen_sink_one_surface.wlfz`) call
  `wl_surface.set_buffer_scale` 1 and 2 on an xdg_toplevel and commit: a base
  for scale mutations.

## Seeds that leave persistent compositor state

Seeds that change output scale/transform/mode/power restore it at the end; a
cut-short run may not.

| seed | state left behind |
|---|---|
| `invalid/gamma_bad_tables.wlfz` | none (controls destroyed with clients) |
| `invalid/lock_ack_bad_serial.wlfz` | abandoned lock replaced + unlocked by c1 at the end |
| `invalid/lock_destroy_while_locked.wlfz` | abandoned lock replaced + unlocked by c1 at the end |
| `invalid/lock_duplicate_output_and_unlock_early.wlfz` | abandoned lock replaced + unlocked by c1 at the end |
| `invalid/lock_surface_errors.wlfz` | each erroring client abandons its lock; c3 recovers at the end |
| `invalid/role_toplevel_as_lock_surface.wlfz` | lock abandoned by c0 is replaced+unlocked by c1 at the end |
| `valid/gamma_control.wlfz` | gamma table applied while the control lives (reset on destroy/disconnect) |
| `valid/output_management_apply.wlfz` | none if completed (config restored); partial run can leave the first output transformed/scaled |
| `valid/output_power.wlfz` | output left ON at end; a cut run may leave the first output powered off |
| `valid/session_lock_disconnect_locked.wlfz` | if the program is cut before the recovery part, the compositor stays LOCKED (abandoned lock). The tail re-locks from c1 (if the compositor replaces an abandoned lock) and unlocks. |
| `valid/session_lock_disconnect_locked_norecover.wlfz` | LEAVES THE COMPOSITOR LOCKED (abandoned session lock). Only a new ext_session_lock that unlocks recovers. Run last / restart the compositor after. |

Also:
- Every **invalid** session-lock seed ends with a recovery client that re-locks
  and unlocks, which clears an abandoned lock on compositors that let a new
  client replace it. `valid/session_lock_recover.wlfz` does the same on its own.
- `valid/session_lock_disconnect_locked_norecover.wlfz` deliberately leaves the
  compositor LOCKED (abandoned lock, nobody unlocks). Run it last, or follow it
  with `session_lock_recover.wlfz` / a restart.
- Gamma tables are reset when the control or its client goes away. Virtual
  devices are removed on disconnect, but the seat's accumulated capabilities
  (pointer/keyboard) may stay set.

## Validation

```
seeds/tools/validate.py --target T [--build B | --compositor CMD] \
    --mode fresh|batch --out DIR seeds/valid/*.wlfz
```

runs each seed with `wlfz-client --trace --result`, checks that the compositor
still answers after every seed, and writes `DIR/summary-<mode>.jsonl`. `fresh`
boots a new compositor per seed; `batch` runs them back to back on one, where
state left by earlier seeds (outputs, layout, seat) can change later ones.

`GLOBALS=FILE gen/gen.py OUT` also writes `OUT/globals_coverage.md`: which of
the globals in FILE (lines of `interface version`, e.g. a target's
`globals.txt`) the valid seeds bind.

# sway layout-state x input-sequence sweep

A deterministic sweep for `-input` builds (see `synth` in
`../README.md`): every layout state is built and then every input
sequence is driven into it, one fresh sway per program. Targeted sweeps
like this one reach a state and an input together far more often than
random fuzzing does.

```
targets/sway/sweeps/gen_sweep.py OUT [--random N --seed S] [--states a,b] [--seqs x,y] [--x11]
targets/sway/sweeps/run.py --root PREFIX --out RES --jobs 6 OUT/det OUT/rand
targets/sway/sweeps/run.py --summarize --out RES
targets/sway/sweeps/min.py --root PREFIX --out MINDIR --match KIND:SUBSTR PROG
```

## Programs (`gen_sweep.py`)

- **States** (35) are built by real clients plus `ctl` layout commands,
  each with 1 to 4 toplevels with server-side decorations:
  - h/v/nested splits, tabbed, stacked, tabbed inside stacked;
  - workspace and global fullscreen inside tabbed, fullscreen in a split;
  - floating over tiling, all floating, sticky, a floating split
    container;
  - scratchpad hidden or shown, a scratchpad split container;
  - marks, an empty workspace, an urgent window, `focus parent` selections;
  - two outputs (also with a tabbed one), a disabled output, no outputs;
  - a session lock (with and without a lock surface);
  - a layer-shell panel with an exclusive zone;
  - popups with and without a grab;
  - gaps, pixel borders, a single window.
- **Sequences** (243) drive `synth` devices:
  - pointer clicks on titles, borders, gaps and empty space, with the
    middle, right and side buttons, and scrolls;
  - title drags to every drop zone (view edges and center, titles, tabs,
    workspace edges, the other output);
  - floating moves, `floating_modifier` moves and resizes, border and
    corner resizes, tiling resizes across splits;
  - touch taps, drags, long presses, two fingers and cancel;
  - tablet taps and drags on titles and borders, proximity out
    mid-drag, tool switches, a pad;
  - 3/4/5-finger swipes, pinches, holds, cancelled and interleaved
    gestures;
  - lid and tablet-mode switches;
  - 24 actions in the middle of 6 kinds of drags (pointer title, border,
    floating, Super+right-button resize, touch, tablet): key bindings
    that move, kill, fullscreen, change the layout, go to the scratchpad
    or another workspace; the client destroying the dragged or the target
    window or disconnecting; the output going away; the device moving to
    another seat or being unplugged; a session lock.
- Each program is the state, then the sequence, with the clients acking
  and committing every configure between steps. Programs end with
  `synth reset`. Symbolic targets (`{t1}`, `{bR0}`, ...) become `synth`
  positions; states without visible views use layout coordinates.
- `--x11` adds 5 X11 states and 9 X11 sequences (see `X_STATES` and
  `X_SEQ`): an Xwayland client's override-redirect window that took the
  keyboard, a menu, a managed window, a lock over a grabbing window; and
  `_NET_ACTIVE_WINDOW`, lock, map while locked, unmap, ungrab, pointer
  grab, click, warp, destroy; these are paired with the X states only.
  Run them with `WLFZ_SWAY_XWAYLAND=1`. Without `--x11` the
  output is unchanged.
- `--random N` adds N programs of a state followed by 3 sequences from
  3 different categories (seeded, so also reproducible).
- Only real values are used (see "Realistic hardware values"), and every
  `ctl` line is checked against the ctl policy at generation time.

## Running (`run.py`)

One fresh sway per program, UBSan non-fatal, `--jobs` in parallel. The
instance is the target's `SwayInstance` with `SWEEP_CONFIG` appended:
bindings from sway's default config (kill, workspaces, layouts,
scratchpad, focus parent, ...), `Mod4+scroll` workspace switching, lid
switch to output disable and enable, and more gesture bindings. The
target's own `instance.py` is unchanged; replay sweep programs with
`run.py`, not `harness/repro.py`, or the bindings are missing.

It records per program (`results.jsonl`):

- the fatal status (crash or hang) and every non-fatal UBSan site;
- ASan reports written while sway exits;
- protocol errors sent to the clients, which are all well-behaved;
- state checks once every client is gone: the engine's
  (`statecheck.py`, see `../README.md`), among them no container is left,
  each seat's focus is in the tree, at most one node is focused, and no
  hidden empty workspace that no seat focuses lingers;
- the client's executed op count, timeouts and failed `ctl` commands,
  to spot vacuous programs, and its `x11` result (with the event log
  of the `--x11` programs);
- with `--kbd`, the keyboard-focus check at each program's checkpoint
  (windows still mapped): sway's focused view against the surface the
  client's keyboard holds (`kbd:focus_mismatch(DETAIL)`, see
  `../README.md`). Programs end with `synth reset`, which takes the
  keyboard away before the checkpoint, so generate them with
  `gen_sweep.py --keep-devices` for this.

`--summarize` buckets all of these into `buckets.json`.

## Minimizing (`min.py`)

`min.py` runs `engine/ddmin.py` over the lines of one program. Each
candidate goes through `run.py`'s runner, and is kept if a bucket
matching `--match` still shows up (e.g. `crash:split_titlebar`,
`tree:container_left`). Lines that create objects other lines use are
removed together with them by ddmin, since without them the signal
goes away.

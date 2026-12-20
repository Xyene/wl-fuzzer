# wlfz-client: the program interpreter

## Semantics worth knowing

1. **rawreq new_ids are dense, not from 0x00f00000.** libwayland-server
   rejects any client id above the next free one (`wl_map_reserve_new`),
   so a 0x00f00000 id is always a protocol error. When the new object's
   interface is known (the typed `new_id` slot of that opcode, or an
   explicit `new:NAME:IFACE:VER`), the id comes from `wl_proxy_create()`.
   That takes the next dense id without sending anything, and it gives the
   object a real proxy, so its events are dispatched and recorded and
   `req` can use it. Only new_ids whose interface is unknown use
   0x00f00000+ (such objects are `skip:no_proxy` in `req`).
2. **Implicit syncs.** libwayland-server drops requests it has not read yet
   when a client hangs up. To keep results deterministic, `disconnect`
   and the end of every program do a bounded `wl_display.sync` on each
   live client. The bound is 2 s, or 250 ms for clients that are `tainted`
   by `raw`. Protocol errors caught by the final sync get
   `op_index == ops_total`.
3. **`h:closed` sends the fd slot with no fd attached.** The kernel rejects
   a closed fd number in SCM_RIGHTS with EBADF, so the server sees a
   message that is missing its fd. In `req` it is `skip:closed_fd`.
4. **Exit 5 means "compositor hang", not just "slow program".**
   - If a `roundtrip` gets no reply within 2 s, or within 300 ms on a
     client `tainted` by `raw`, the client opens a fresh connection and
     sends a sync with a 500 ms budget.
     - If the compositor answers, only this client's stream is stuck (for
       example after a truncated `raw`). The client is ended
       (`client_dead`, error "stuck") and the op is `skip:rt_timeout`.
     - Otherwise a tainted client waits out the rest of the 2 s.
   - When the 5 s program budget runs out, the client probes the same way
     with a 1 s budget.
     - If the compositor answers, the result has `"timeout": true` and
       `"compositor_responsive": true`, the exit code is 0, and later
       programs still run.
     - Only a probe that gets no reply gives exit 5, which also stops the
       run. A hang therefore exits at about 6 s.
     - A SIGALRM watchdog at 7 s is the backstop.
   - Statuses in `skipped` always carry the `skip:` prefix, including
     `skip:client_dead` and `skip:conn_dead`.
4b. **The binary has a DT_RPATH to the system library directory**, so it
   always uses the system libwayland-client and libxkbcommon, even when it
   inherits a sanitized compositor's `LD_LIBRARY_PATH` from the harness.
   The ASan client build inherits `ASAN_OPTIONS` (including `log_path`)
   from that env, so run it with your own `ASAN_OPTIONS`.
5. **`i:` and `u:` are interchangeable** for int/uint args in `req`. Both
   are 32-bit on the wire, so libwayland cannot fail on the mix. Every
   other type mismatch is `skip:argtype`.
6. **Parse errors don't stop a multi-program run.** A program that fails
   to parse gets a result line with `"parse_error": "line N: ..."`,
   `ops_executed` 0, and `ops_total` set to the number of ops parsed
   before the error. Later programs still run, and the exit code is 2 unless
   a 3, 4 or 5 happens. More than 4096 ops is a parse error.
7. **`--checkpoint` pauses each program before it hangs up.** After the
   final sync, with every window still mapped, the client writes
   `wlfz-checkpoint` and a newline to stdout and waits for any input on
   stdin (or EOF, at most 30 s; the wait isn't counted against the 5 s
   budget). The engine and `repro.py --state-checks` read the
   compositor's state there. A program that timed out or failed to
   connect gets no checkpoint. The reply line may hold command letters:
   `k` syncs every connection and records the keyboard focus (`kbd`
   below), `p` reads the focus-probe key, `f` waits for pending frame
   callbacks.
8. **`--interactive` drives the client from stdin.** Instead of program
   file arguments, the client reads op lines from stdin one at a time or
   in chunks until EOF, with the per-op watchdog disabled while idle on
   stdin (like `--checkpoint`). While waiting for more input on stdin,
   it also polls live untainted Wayland connections and active transfer
   pipes so asynchronous events arrive and large `sendsize` writes keep
   progressing without extra roundtrips; already-buffered lines in a
   chunk still
   execute back-to-back before polling. Every stdout line is flushed
   immediately with a `wlfz-` tag:
   - `wlfz-mark NAME` — printed by `mark NAME [cN]` after roundtripping
     `cN` (or every live client when `cN` is omitted), so the caller can
     wait for a step to settle; `mark` also works in batch programs;
   - `wlfz-ev cN NAME IFACE#ID.EVENT(ARGS)` — each dispatched event
     (`NAME` is the object's program name, or `-`);
   - `wlfz-obj cN NAME IFACE#ID` — each bound, created, or named object;
   - `wlfz-skip OP REASON` — skipped ops;
   - `wlfz-error cN IFACE#ID CODE MESSAGE` / `wlfz-dead cN ERROR` —
     protocol errors and connection failures;
   - `wlfz-parse-error LINE MESSAGE` — syntax errors on stdin (the
     session stays open and exits 2 on shutdown unless a worse error
     happened);
   - `wlfz-result JSON` — the final result object on stdin EOF, after
     the implicit final sync and teardown (also written to `--result` if
     given).

Additions (all backwards compatible):

- **Implicit names.** Each client's display and registry are named
  `cN_display` (id 1) and `cN_registry`. Example:
  `req c0_registry.bind u:$ev:c0_registry.global.0 new:o:wl_output:4`.
- **Live registry.** global and global_remove events keep the registry
  list current, so `bind cN X IFACE@K` sees globals added later (for
  example after a `ctl` command that adds an output).
- **`$ev!:NAME.EVENT.IDX`** works like `$ev`, but each recorded event
  value can be used once. If the event hasn't arrived again since the
  last op that used it, or has never arrived, the op is `skip:stale` and
  is not sent. Use it for `ack_configure` so that duplicated ops do not
  ack the same serial twice.
- **`cN_IFACE_K` aliases** for server-created objects are always unique
  per client, unlike `IFACE_K`, whose first creator wins.
- **`h:shm:solid:WxH:COLOR`**, **`h:shm:quad:WxH[:TL:TR:BL:BR]`**,
  **`h:shm:checker:WxH[:CELL[:C1:C2]]`** (and `h:shm_ro:...` equivalents):
  `W * H * 4`-byte memfds filled with ARGB8888 (`0xAARRGGBB`, little-endian)
  patterns for `wl_shm.create_pool`, usable on any `wl_surface` buffer
  including cursor surfaces. Each colour is 6 hex digits (`RRGGBB`, opaque
  alpha `ff`) or 8 hex digits (`AARRGGBB`). `quad` splits at `W/2` and `H/2`
  and defaults to red, green, blue, yellow (`ff0000`, `00ff00`, `0000ff`,
  `ffff00`); `checker` defaults to cell size `8` with `ffffff` and `000000`.
- **`h:udmabuf:SIZE[:BYTE]`**: a real Linux DMA-BUF fd created from a
  `memfd_create` buffer sealed with `F_SEAL_SHRINK` and exported via
  `UDMABUF_CREATE` on `/dev/udmabuf` (or `$WLFZ_UDMABUF_DEV`). `SIZE` is
  1..16 MiB (rounded up to the system page size for the ioctl) and
  counted against the per-program 64 MiB shm budget; optional `BYTE` is
  1-2 hex digits used to fill the first `SIZE` bytes. Program load fails
  with a parse error (exit 2) if `/dev/udmabuf` cannot be opened read-write.
- **`h:syncobj[:SIGNAL_POINT]`**: a real DRM sync object fd created on
  `/dev/dri/renderD128` (or `$WLFZ_DRM_RENDER_DEV`) via
  `DRM_IOCTL_SYNCOBJ_CREATE` and exported with
  `DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD`. When `SIGNAL_POINT` (`uint64`, decimal
  or `0x` hex) is given, the syncobj is signalled at that timeline point
  before export (`DRM_IOCTL_SYNCOBJ_TIMELINE_SIGNAL`). The client keeps the
  syncobj handle until program end (associated with the request's `new:NAME`
  when present) so later `syncobj_signal` ops can signal it. Skips cleanly
  with `skip:no_drm`, `skip:no_syncobj`, or `skip:syncobj_limit` when the
  render node is unavailable, does not support syncobjs, or exceeds 128
  syncobjs per program.
- **`syncobj_signal TARGET POINT`**: signal timeline point `POINT`
  (`uint64`, decimal or `0x` hex) on an earlier `h:syncobj` handle, where
  `TARGET` is either the `new:NAME` of the request that created it or a
  0-based index into the program's created syncobjs. Skips cleanly with
  `skip:no_drm`, `skip:unknown_syncobj`, or `skip:syncobj_error`.
- **Named shared-memory fds (`fd_shm`, `h:$NAME`, `fd_trunc`, `fd_grow`,
  `fd_write`, `fd_close`)**: a per-program table of up to 64 unsealed
  memfds that stay open in the client after being sent (each `h:$NAME`
  sends a `dup` and leaves the table's fd open), counted against the
  64 MiB shm budget and written via `pwrite()` only (never `mmap()`) so
  shrinking a file cannot SIGBUS the client on its own mapping:
  - `fd_shm NAME SIZE [BYTE]` creates a `SIZE`-byte (0..16 MiB) memfd
    optionally filled with hex `BYTE`; `fd_shm NAME keymap` creates a
    memfd pre-filled with the xkbcommon keymap (`u:$keymap_size` bytes).
    Re-defining `NAME` closes its previous fd.
  - `h:$NAME` passes a duplicate of the named shm fd in any `req` or
    `rawreq` fd slot (e.g. `wl_shm.create_pool`, `zwp_virtual_keyboard_v1.keymap`,
    `zwlr_gamma_control_v1.set_gamma`, `wp_image_description_creator_icc_v1.set_icc_file`).
  - `fd_trunc NAME NEW_SIZE` calls `ftruncate()` to `NEW_SIZE` (0..16 MiB)
    to shrink or resize a backing file before or after a commit.
  - `fd_grow NAME NEW_SIZE [BYTE]` extends the file when `NEW_SIZE` is
    larger than its current size, optionally filling the added range
    with hex `BYTE` (no-op if already at least `NEW_SIZE`).
  - `fd_write NAME OFFSET LEN BYTE` fills `LEN` bytes at `OFFSET` with
    hex `BYTE`; `fd_write NAME OFFSET a:HEX` writes raw hex bytes at
    `OFFSET` (extending the file if `OFFSET + LEN` is past EOF, up to
    16 MiB).
  - `fd_close NAME` closes the client's fd in slot `NAME`.
  Skips cleanly with `skip:unknown_fd`, `skip:fd_closed`, `skip:fd_limit`,
  `skip:shm_limit`, `skip:no_keymap`, or `skip:fd_error`.
- **`shot OUTPUT PATH`**: save what an output shows as a PPM. Syncs every
  client, then captures the OUTPUT-th `wl_output` global (from 0) with
  `zwlr_screencopy_v1`, cursor included, on a connection of its own. The
  image has the pixels of the output's mode, before its scale and
  transform, unlike one from `grim`, which goes by the logical size.
  `skip:shot_*` if it can't be captured or written. The client doesn't judge
  the image: that is for the caller, usually a test that runs
  `--interactive`. The engine doesn't generate `shot`.
- **`u:$keymap_size`**: the size in bytes, including the trailing NUL, of
  the `h:keymap` keymap, the xkbcommon evdev/pc105/us keymap.
- **`h:listen_sock`**: a listening AF_UNIX socket on an autobound
  abstract address, for `wp_security_context_manager_v1.create_listener`.
- **`connect cN sec`**: connect to the last `h:listen_sock` instead of
  the compositor's socket, as a sandboxed client of a security context
  does (only after the context's `commit` does the compositor accept on
  it). `skip:sec_no_listener` if the program made none, `skip:sec_refused`
  if the connection fails; the globals come with a 300 ms sync.
- **`name NAME o:$ev:OBJ.EVENT.IDX`**: also name the object in that event
  arg NAME (e.g. the `wl_data_offer` of `wl_data_device.enter`, or the
  tool of `zwp_tablet_seat_v2.tool_added`), so later ops can use it
  without knowing its server-assigned alias. `skip:unresolved` if the
  event hasn't arrived or its object is gone.
- **`sendsize cN BYTES [hold]`** (0 to 1 MiB): from now on, the `send`
  events of client N's data sources (`wl_data_source`, primary selection,
  wlr and ext data control) get BYTES of text written into their fd,
  without blocking while the client syncs and dispatches, before it is
  closed (0, the default: closed at once, empty). With `hold`, the fd
  stays open after all BYTES are written until a `drain` op closes it.
  The read end of every `h:pipe_w` (`receive`) is drained to EOF the same
  way. The result then has `data`: `{sent, received}` byte counts.
- **`h:pipe_w_slow`**: an `h:pipe_w` whose read end is not read until a
  **`drain`** op (no arguments), as a client that pastes only once it
  has painted: the writer (a source, or Xwayland for an X11 owner) finds
  the pipe full. `drain` reads every such pipe from then on and closes
  any held `sendsize ... hold` fds once their bytes are sent.
- **`xfercheck`** (no arguments, anywhere in the program): check the
  program's data transfers. Each X11 selection owner's text (`x11 selown
  ... data=N`, N of 32 or more) starts with a 32-byte header naming the
  owner and N, so a reader knows what it should get. Before the client
  hangs up, readers and owners keep going for 300 ms (up to 1.5 s while
  an owner went away less than 1 s ago); after its connections are
  closed, it gives the compositor 1 s. The result gets `xfer`: `pipes`
  (receive pipes), `faults`, the counts `short`, `noeof`, `fd_held`
  (`fd_held_send` of them sources' send pipes), and `xwin` (the count
  of 10x10 X windows at 0,0, the size Xwayland bridges use for their
  transfer windows, at the first `x11 connect` and at the end; -1: not
  counted). The faults:
  - `short`: a reader got EOF before all of its owner's text, while
    that owner still owned the selection (as the X server says) and
    answered in full (no `stall=`/`exit=`, not gone, no window of its
    connection destroyed);
  - `noeof`: a reader had no EOF 1 s after its owner's connection
    closed while it owned the selection; a reader that got nothing
    counts only once every owner of the program is gone, and none lost
    the selection while the compositor still waited for its answer;
  - `fd_leak_recv`, `fd_leak_send`: once the program's connections
    were closed, the compositor (the peer of the Wayland socket) still
    had one of their receive pipes, or of their sources' send pipes,
    open (`/proc/PID/fd`);
  - `xwin_leak`: the X server then had more 10x10 transfer windows than
    at the start (not checked after `killserver` or `killwm`).
  A program that ran for more than 3.5 s, or timed out, is not checked
  (`skipped` in `xfer`), nor one with more pipes or owners (16 `selown`
  to windows) than the checks follow (`full`), nor, for `fd_leak_*` and
  `xwin_leak`, one where an owner lost the selection (gave it up,
  another client took it, or its window was destroyed while its client
  lived on) without finishing a request of the compositor's
  (`orphaned`): nothing in the X protocol ends such a request.
- **`wl_fixes`** (`protocols/fallback-wl-fixes.xml`, for system
  wayland.xml files older than 1.24): `destroy_registry` also destroys
  the client's proxy of that registry, so a later `bind` on it is
  `skip:dead`.
- **`o:$ev:NAME.EVENT.IDX`**: resolves an object or new_id event arg to the
  live object with that id.
- **`rawreq cN#ID OPCODE ...`**: targets a raw object id on client N.
- **`wait`** values above 100 are clamped to 100.
- **Extra result keys**, which can be ignored:
  - `parse_error`: string or null.
  - `client_dead`: `[{client, op_index, error}]` for libwayland or socket
    failures that are not a `wl_display.error`.
  - `ctl_failed`: op indices of `ctl` commands the compositor reported
    as failed.
  - `target`: the target the client was built for (see below).
  - `tainted`: clients that used `raw`.
  - `lock_leaks`: input events (`wl_keyboard.enter`, `wl_pointer.motion`,
    `wl_pointer.button`, ...) a connection got while another one's
    `ext_session_lock_v1` was locked, one entry per event name (for keys
    and buttons, presses only: a release can end a press made before).
    Counted from the `locked` event, and only on connections that
    finished a sync started after it, so that events sent before the
    lock don't count. A `ctl` command run while locked first syncs the
    other connections; an `unlock_and_destroy` first syncs them all, to
    read what they got. Counting stops at any `unlock_and_destroy`, at
    `finished`, at a `lock` request that may replace an abandoned lock
    (until its `locked`), and for good at the first `raw` or `rawreq`.
  - `enum_accepted`: `[{iface, request, arg, value, version, op_index}]`
    for requests sent on a non-inert object and untainted connection with
    an enum or bitfield argument invalid for the bound version (entries
    checked against `since`, unknown bits for bitfields) where the client
    survived the next roundtrip without being disconnected. Requests
    whose specification permits ignoring or clamping invalid values
    (or pre-enum legacy boolean versions such as
    `zwlr_layer_surface_v1.set_keyboard_interactivity` v1..v3) are
    allowlisted (`WLFZ_ENUM_NO_ALLOWLIST=1` disables the allowlist for
    sweeps).
  - `kbd` (checkpoint command `k`): `{pid, stable, grab, full, unnamed,
    clients, held, toplevels}`. `clients`: connections with a usable
    keyboard (live and not inert, on a connection that is not tainted,
    made while the seat had a keyboard: its keymap came before the next
    sync returned; of a `wl_seat` with the keyboard capability whose
    global is still there and that is `seat0` if it sent its name;
    `unnamed`: one of them did not). `held`: per connection, the surfaces its usable
    keyboards hold (the last `enter` without a `leave`), each as
    `{client, role}` with role `toplevel` (a popup or subsurface counts
    as the toplevel it is on; then also `app_id` and `title`, as last
    sent), `layer`, `lock`, `other` or `unknown`. `toplevels`: every live
    toplevel of an untainted connection as `{client, role, app_id, title}`. `stable`: no `enter` or
    `leave` came during the command's sync. `grab`: an `xdg_popup.grab`
    was sent. `full`: more surfaces were made than the client tracks
    (64), so `held` and `toplevels` may miss some.
  - `keymap` (programs that make a `zwp_virtual_keyboard_v1`): `{vks,
    raw, final, judged, stale}`. After each `roundtrip` that returns and
    after the final sync (before the checkpoint), with exactly one
    virtual keyboard made in the program (`vks`: how many were) and no
    `raw`/`rawreq` (`raw`), the client compares each live `wl_keyboard` of
    the virtual keyboard's seat (by the global's name) with the virtual
    keyboard's last `keymap` request: the keyboard's last
    `wl_keyboard.keymap` must have that format. A pair counts (`judged`)
    once syncs show the server handled the request and the keyboard's
    connection read what it sent then: a sync on the keyboard's
    connection that started after the request (same connection), or
    after a sync on the virtual keyboard's connection that did. Only
    live, untainted connections, keyboards with a keymap, a sync since
    they were made and a live `wl_seat` count. `stale`: the mismatches,
    one per (got, want) pair of formats, as `{op, client, got, want}`.
    `final`: the client checked after the final sync, so a checkpoint
    followed. Whether the virtual keyboard is the seat's keyboard is the
    target's to tell (sway: `kbd_keymap_stale`).
  - `compositor_responsive`: null unless `timeout`; see deviation 4.
  - `server_objs`: list of unique `cN_IFACE_K` names of server-created
    objects adopted by any client during the program (capped at 256),
    preserved across disconnects so the engine can feed observed server
    objects back into mutation instead of guessing `_0`.
- **Index convention.** `op_index` and the indices in `skipped` and
  `degraded` are 0-based over op lines. Blank and comment lines are not
  counted.

## Build / test

```
make -C client TARGET=sway        # build/wlfz-client (-O2 -g -Wall), sway target
                                  # X11=1 (default if pkg-config finds xcb): x11 ops
make -C client TARGET=sway asan   # build/wlfz-client-asan (ASan+UBSan, -O1)
make -C client                    # TARGET=none: ctl ops are skipped
harness/launch.py --target sway --build plain -- bash client/test.sh [--asan]
client/tools/selffuzz.py --target sway --build plain --duration 600
```

Changing `TARGET` regenerates the protocol tables. `XML="DIR ..."` adds
protocol sources ahead of the target's and the system's.

- `gen_protocols.py` reads protocol XMLs in priority order: each `--xml`
  (`XML`, the target's `TARGET_XML`, then the wlroots protocols vendored
  in `protocols/`), then the system `wayland.xml` and wayland-protocols
  (stable, staging, unstable) found with pkg-config.
  The first copy of each interface wins. A file that only partly overlaps
  an earlier one is skipped (e.g. `xdg-shell-unstable-v5`).
- It runs `wayland-scanner` private-code and client-header into
  `build/gen/`, and renames every `X_interface` symbol to
  `wlfz_X_interface`. Our tables therefore never clash with the ones the
  system libwayland-client exports, which may be older; marshalling only
  uses our tables, so it works with any libwayland-client of 1.20 or later.
- It emits `build/gen/wlfz_registry.c`: interface name →
  `const struct wl_interface *`, plus arg names, destructor flags and
  `since`.
- It writes `build/protocols.json` for the engine: interfaces, enums and
  the globals the compositor advertises, from the target's
  `TARGET_GLOBALS` file. `gen_protocols.py --live --write-globals FILE`
  reads them from the compositor at `$WAYLAND_DISPLAY` instead, e.g.
  under `harness/launch.py`. It warns if a global is missing from the
  tables or advertises a higher version.

## How it works (src/)

- **parse.c**: a purely syntactic parser. Name, interface and signature
  problems are caught at run time as `skip:` reasons.
- **run.c**: the executor.
  - `req` validates the following, in order, then calls
    `wl_proxy_marshal_array_flags` with the generated metadata:
    1. the name exists;
    2. the client is alive;
    3. the object is alive and has a proxy;
    4. the request exists, and its opcode is below `method_count`;
    5. `since` ≤ the bound version;
    6. the arg count matches;
    7. each arg's type, nullability, object liveness, same client, and
       object interface;
    8. the untyped new_id's interface is known;
    9. the live-object limit;
    10. the total wire size is ≤ 4096;
    11. fd creation succeeds. Fds are created last, so a skip has no side
        effects.

    Destructors use `WL_MARSHAL_FLAG_DESTROY`.
  - **Events.** One `wl_proxy_add_dispatcher` dispatcher is installed on
    every proxy, including server-created ones; those are adopted inside
    the handler of the event that created them. It records:
    - the last args of every event on every object (`$ev`);
    - the last event arg named `serial` per client (`$serial`);
    - server-created objects per client, as `$new:IFACE:K` and auto-names
      `IFACE_K`. Auto-names never overwrite a name that already exists.

    Fds received in events are closed. Destructor-type events destroy the
    proxy.
  - **No blocking libwayland calls.** All waits use prepare_read, poll
    with a deadline, read_events and dispatch_pending. Events are only
    read during `connect` (registry roundtrip), `roundtrip`, `dispatch`,
    `disconnect` and the final sync, never implicitly between ops. That
    keeps `$ev` values deterministic.
  - **Protocol error text.** It is captured through
    `wl_log_set_handler_client`. libwayland-client 1.23 keeps reading
    after a `wl_display.error`, and when the server has hung up with our
    requests unread it gets ECONNRESET and drops the queued error. So
    before every libwayland read the client peeks at the socket and keeps
    any `wl_display.error` that ends the stream; the trace marks these
    `(salvaged)`. Writes are not attempted on a socket that has already
    hung up until it has been drained.
  - **rawreq and raw** flush libwayland first, then `sendmsg` on
    `wl_display_get_fd()` with `MSG_NOSIGNAL|MSG_DONTWAIT`; fds go in
    SCM_RIGHTS (≤ 28). A rawreq message can be up to 0xfffc bytes.
  - **Limits**: 4 clients (c0..c3), 4096 ops, 2048 live objects per
    client, 16 MiB per shm fd and 64 MiB of shm per program, 5 s per
    program. A SIGALRM watchdog at 7 s writes a minimal result line and
    `_exit(5)`s, in case anything blocks unexpectedly.
- **target.h**: the interface to the target linked in with `TARGET=`
  (`targets/<name>/target.mk` lists its sources). `ctl "CMD"` asks the
  target's policy (`target_ctl_allowed`, loaded from `--ctl-policy FILE`,
  `$WLFZ_CTL_POLICY`, or `targets/<name>/<target_policy_file>`) and then
  its transport (`target_ctl`, which must use only libc so that C
  reproducers can inline it). The transport gets a deadline of 2 s, or the
  end of the program budget.

## X11 ops

`x11 SUBCOMMAND ARGS...` makes the client an X11 client (libxcb) of the
X server in `$WLFZ_DISPLAY` (never `$DISPLAY`, so that a program can not
open windows on the desktop of whoever runs it), to fuzz the window
manager a compositor runs for Xwayland (wlroots' XWM in sway). All of it
is in `src/x11.c` (libc + libxcb, xcb-shape and xcb-xfixes only, inlined
into C reproducers).

```
x11 connect X                     X = x0..x3; waits up to 1 s for a WM (WM_S0 owner);
                                  a connection the server closed is reaped first
x11 disconnect X
x11 sync X                        X round trip, wl_display.sync on a fresh Wayland
                                  connection, X round trip; then records events
x11 create X W PARENT X Y WIDTH HEIGHT [bw=N] [or] [io] [ev=MASK]
                                  PARENT root|WINDOW; or = override-redirect,
                                  io = InputOnly; a background pixel, and the
                                  event mask MASK (default structure,property,focus)
x11 map W | unmap W | destroy W
x11 focus W [revert=pointer|parent|none]
                                  SetInputFocus, revert-to PointerRoot by default
x11 configure W [x=N] [y=N] [w=N] [h=N] [bw=N] [stack=above|below|topif|bottomif|opposite] [sibling=W2]
x11 reparent W PARENT X Y [by=X] [save]
                                  by W's connection, or by X (an embedder: XEmbed,
                                  a tray, tabbed); save: X first adds W to its
                                  save-set (W goes back to the root, mapped, when
                                  X's connection closes)
x11 attr W or=0|1                 ChangeWindowAttributes override-redirect
x11 prop W ATOM TYPE FORMAT [mode=replace|prepend|append] VALUE...
                                  FORMAT 8: s:"bytes" (C escapes) or bytes as numbers;
                                  16/32: numbers, a:ATOM, w:WINDOW (root, none, a name
                                  or a number)
x11 delprop W ATOM
x11 msg X WINDOW TYPE [to=root|W] [mask=redirect|notify|none] [fmt=8|16|32] VALUE...
                                  ClientMessage about WINDOW, by default to the root
                                  with SubstructureRedirect|SubstructureNotify (EWMH)
x11 select X WINDOW MASK          XSelectInput (ChangeWindowAttributes event-mask)
x11 grab X WINDOW kbd [owner]     GrabKeyboard, async, CurrentTime (dmenu grabs root)
x11 grab X WINDOW ptr [owner] [confine=WINDOW] [ev=MASK] [cursor=font:N|pixmap|none]
                                  GrabPointer; MASK of button, motion, enter
                                  (default button); optional cursor (freed after grab)
x11 ungrab X kbd|ptr              UngrabKeyboard / UngrabPointer
x11 warp X WINDOW X Y             WarpPointer to X,Y in WINDOW
x11 cursor W font N|pixmap|none   CreateGlyphCursor from the "cursor" font (N in 0..152)
                                  or CreatePixmap + CreateCursor (16x16 with mask), set
                                  CWCursor and FreeCursor; none sets cursor 0
x11 hidecursor X WINDOW           XFixes HideCursor on WINDOW (root or window name)
x11 showcursor X WINDOW           XFixes ShowCursor on WINDOW (root or window name)
x11 shape W input|bounding|clip RECT...|empty|none
                                  Shape extension: ShapeRectangles with X,Y,W,H rects
                                  (or 0 rects for empty), or ShapeMask None to reset
x11 shape W select 0|1            ShapeSelectInput for ShapeNotify events on W
x11 dndtarget X W|none [accept=0|1] [action=copy|move|ask|private|none] [finish=0|1]
                                  set XdndAware v5 on W; X answers XdndEnter and
                                  XdndPosition with XdndStatus (sent to the source
                                  window), XdndDrop with ConvertSelection on
                                  XdndSelection (incl. INCR), then XdndFinished;
                                  defaults accept=1 action=copy finish=1; none drops
                                  X's targets
x11 log X                         log every event and error read on X until it
                                  disconnects
x11 selown X SELECTION W|none [data=N [incr] [stall=K|exit=K]]
                                  SetSelectionOwner; with data=N (bytes, up to
                                  1 MiB) X answers SelectionRequests on W as a
                                  text source: TARGETS, TIMESTAMP, UTF8_STRING,
                                  STRING, TEXT, text/plain[;charset=utf-8];
                                  incr: INCR in 64 KiB chunks above 64 KiB, each
                                  sent when the requestor deletes the property;
                                  stall=K: it stops answering text requests
                                  after K chunks (0: does not answer them), as
                                  a hung owner; exit=K: then it also closes
                                  its connection, as one that exits
x11 convsel W SELECTION TARGET PROPERTY
x11 getprop W ATOM                read a property into the result (x11.read)
x11 getgeom W                     read the geometry into the result (x11.read)
x11 killserver segv|kill          the X server dies (SIGSEGV or SIGKILL), as when
                                  Xwayland crashes; then wait (bounded) until a new
                                  one has started
x11 killwm X                      XKillClient on the window manager (WM_S0's owner)
x11 killclient X W                X's XKillClient on the client that created W (a
                                  window of the program), as xkill does; then a
                                  round trip on that client's connection, which
                                  is dead (in `dead`) unless W was destroyed
```

MASK is `none` or event names joined by commas: `key` (KeyPress,
KeyRelease), `button` (ButtonPress, ButtonRelease), `motion`, `enter`
(EnterWindow, LeaveWindow), `focus`, `structure`, `substructure`,
`property`, `exposure`. `grab` waits for the reply and records its status
in the result as `WINDOW.grab_kbd` / `WINDOW.grab_ptr`: `success`,
`already_grabbed`, `invalid_time`, `not_viewable`, `frozen`, or `error`.

`killserver` and `killwm` act on the Xwayland whose first argument is
`$WLFZ_DISPLAY` (wlroots starts it as `Xwayland :N ...`), and only on
one older than 6.1 s: wlroots restarts an Xwayland that dies only if it
lived more than 5 s (else `x11_server_young`). Before acting they append
`kill WRAPPER PID` or `killwm WRAPPER PID` to `$WLFZ_XWL_STATUS` (if
set; the sway target's attribution of Xwayland deaths,
`targets/sway/xwl.py`). After `killserver` every connection is gone:
the slots are free for a new `connect`, and the windows' names are
forgotten. After `killwm` the server and the connections live on, with
no window manager; Xwayland, started with `-terminate`, exits once its
last client has gone, and wlroots restarts it.

Window ops use the connection that created the window. A destroyed
window's name still resolves to its old XID. Atoms are interned by name.
Requests are not checked: X errors (BadWindow, BadValue, ...) come back
asynchronously and are counted. Events are only read by `sync` (and the
implicit sync at the end of the program, after which the connections are
closed), so the counts are deterministic.

The result line gets an `"x11"` object when the program used x11 ops:
`errors` (count), `events` (counts by name; `Error:BadWindow`,
`ClientMessage:WM_PROTOCOLS:WM_DELETE_WINDOW`, ...), `connected`, `dead`
(connections the server closed, e.g. a WM's or `killclient`'s
`XKillClient`), `read`
(`getprop`/`getgeom` values by `WINDOW.ATOM` / `WINDOW.geometry`, `.2`,
`.3` for later reads; `grab` statuses too) and `no_wm` (connections that
saw no WM). When a `killserver`, `killwm` or `killclient` ran or a kill was skipped
as too young, it also has `kill`: how many `server` and `wm` kills ran,
were skipped as too `young`, after how many the X server was `back`
within the op, and how many `client` kills ran. With
`x11 log X`, it also has `log`: one line per event or error read on a
logged connection, in the order read, `"OP CONN EVENT WINDOW FIELDS"` (and
`log_dropped` past 512 lines). OP is the index of the op that read it (a
`sync`, or ops_total for the final sync; an error that comes instead of a
reply, as for `grab` or `getprop`, at that op). WINDOW is the program's
name for the window the event is about, `root`, `none` or `other`; no
XIDs or timestamps, so logs compare across runs:

```
"9 x0 FocusIn p0 detail=nonlinear mode=normal"
"12 x0 KeyPress p0 key=38 state=0"          (X keycode: evdev + 8, so KEY_A)
"12 x0 ButtonPress p0 button=1 x=10 y=20 state=0"
"12 x0 ConfigureNotify p0 x=100 y=100 w=200 h=150 bw=0 or=1"
"12 x0 MapNotify p0 or=1"
"12 x0 PropertyNotify p0 _NET_WM_STATE new"
"12 x0 ClientMessage p0 WM_PROTOCOLS WM_TAKE_FOCUS fmt=32"
"12 x0 MappingNotify request=1"
"12 x0 ShapeNotify p0 kind=input shaped=1 x=10 y=10 w=50 h=50"
"14 x0 Error BadWindow major=12 minor=0"
```

A ` sent` suffix marks a SendEvent (e.g. the WM's synthetic
ConfigureNotify). With `--trace` the same lines, without OP and CONN, go
to stderr as `  [xev x0] ...`. Programs without `log` get exactly the result and
trace they got before it existed. Events arrive asynchronously through
Xwayland and the compositor, so an event can move to a neighbouring
`sync` between runs; assert on what arrived between two ops, not on the
exact index, where it matters.

A selection owner with `data=` adds `sel` to the result: requests
`answered` and `refused` (an unknown target, answered with property
None) and data `bytes` sent; with owners that stopped (`stall=`,
`exit=`), how many `stalled` and `exited`. An XDnD target (`dndtarget`)
that received events adds `dnd`: `enter`, `position`, `status`, `drop`,
and `finished` counts.

Not covered: passive grabs (GrabKey, GrabButton), synchronous grab modes
and AllowEvents, XInput2, and the XDND source side (an X window that
starts a drag). Skip
reasons: `x11_unsupported` (client built with `X11=0`), `x11_no_display`,
`x11_connect_failed`, `x11_already_connected`, `x11_no_conn`,
`x11_conn_dead`, `x11_unknown_name`, `x11_name_taken`, `x11_syntax`,
`x11_limit` (4 connections, 256 windows, 64 KiB per property),
`x11_x_error` (an atom could not be interned), `x11_timeout`,
`x11_no_server` (no Xwayland of `$WLFZ_DISPLAY` to kill),
`x11_server_young`, `x11_no_wm` (nobody owns WM_S0).

## Exit codes / skip reasons

- **Exit codes**:
  - 0: ok (protocol errors are normal);
  - 2: parse error in some program;
  - 3: connect failed (the program stops and no further programs run);
  - 4: internal error (out of memory, result file);
  - 5: timeout (the same rule applies).
- **skip reasons**:
  - names and state: `unknown_name`, `no_client`, `already_connected`,
    `conn_dead` (a protocol error ended the connection, or it was
    disconnected), `client_dead` (libwayland or socket failure), `dead`,
    `dead_arg`, `no_proxy`, `cross_client`;
  - interfaces and globals: `unknown_iface`, `no_global`;
  - request validation: `no_request`, `since`, `argc`, `argtype`, `null`,
    `iface`, `raw_id`, `unresolved`, `stale`;
  - limits: `obj_limit`, `too_big`, `too_many_fds`, `shm_limit`, `syncobj_limit`,
    `fd_limit`;
  - fds: `closed_fd`, `fd_error`, `unknown_fd`, `fd_closed`, `no_keymap`,
    `no_udmabuf`, `no_drm`, `no_syncobj`;
  - syncobj: `unknown_syncobj`, `syncobj_error`;
  - roundtrip: `rt_timeout`;
  - shot: `shot_no_output`, `shot_no_screencopy`, `shot_capture_failed`,
    `shot_format` (not a 24- or 32-bit RGB format), `shot_connect`,
    `shot_timeout`, `shot_memory`, `shot_file`;
  - ctl: `ctl_denied` (policy), `ctl_timeout`, `ctl_error`, and reasons
    a target adds (`ctl_unsupported` for the none target);
  - x11: `x11_*`, see "X11 ops".

## Examples (examples/*.wlfz, all checked by test.sh)

A target's own examples (`targets/<name>/examples/`, with a `checks.py`)
run too.

| file | shows |
|---|---|
| xdg_toplevel_shm | correct toplevel, shm buffer, `$ev` configure ack, frame callback |
| rawreq_use_after_destroy | destroy, then `req` → `skip:dead`, then `rawreq` on the stale id → `wl_display.error` |
| raw_garbage | garbage header → invalid_object; truncated bytes + disconnect; a third client unaffected |
| bind_version_violation | `bind` clamps, `bind!` → wl_registry error |
| invalid_request | each typed skip reason + an `ack_configure` bad serial → protocol error |
| two_client_data_device | c0 data-control selection, c1 `wl_data_offer_0` from `$new`, pipe receive |
| all_kinds | every arg kind and fd kind, `$serial` `$ev` `$new` `$keymap_size`, 4 clients |
| rawreq_wrong_types | array-for-string, embedded NUL, bad opcode, version-gated request on the wire |

## Known limitations

- No GPU-native GEM/GBM fds. `h:` gives memfd, sealed memfd, named
  shared-memory fds (`fd_shm` / `h:$NAME`, manipulable after send via
  `fd_trunc`, `fd_grow`, `fd_write`, `fd_close`), Linux
  `udmabuf` DMA-BUF (`h:udmabuf:SIZE[:BYTE]`, requiring `/dev/udmabuf`),
  DRM sync objects (`h:syncobj[:SIGNAL_POINT]`, using `/dev/dri/renderD128`
  or `$WLFZ_DRM_RENDER_DEV`), keymap, /dev/null, pipe ends, listening
  socket, or a missing fd.
- `$ev` is not supported for array args. As a number, it yields the array
  length.
- Error attribution: `op_index` is the op during which the error was
  read, usually the next `roundtrip`, not the request that caused it.
- In `req`, strings stop at the first NUL (libwayland uses strlen). Use
  `rawreq` for embedded NULs.
- The ASan build suppresses LSan reports from `wl_display_read_events`.
  Those are libwayland's own leaks of server-created proxies for events
  that were never dispatched because the connection died. The client's
  own allocations and the proxies it creates are still leak-checked.

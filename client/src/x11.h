/* The `x11` op: an X11 client inside wlfz-client, for fuzzing an X window
 * manager (wlroots' XWM under Xwayland) through the X server.
 *
 *   x11 SUBCOMMAND ARGS...        (see client/README.md, "X11 ops")
 *
 * x11.c depends on libc and libxcb only (it is compiled to a stub that
 * skips every op when built without WLFZ_X11), so that repro_c/wlfz2c.py
 * can inline it into C reproducers like the ctl transport.
 */
#ifndef WLFZ_X11_H
#define WLFZ_X11_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum x11_result {
	X11_OK,
	X11_SKIPPED,    /* not sent; *why is the skip reason */
	X11_TIMEOUT,    /* the X server did not answer before the deadline */
};

/* per-program state: x11_program_end syncs and closes every connection */
void x11_program_begin(void);
void x11_program_end(int64_t deadline_ms);
/* run one sub-command (the text after "x11 "), waiting at most until
 * deadline_ms (CLOCK_MONOTONIC milliseconds) */
enum x11_result x11_exec(const char *cmd, size_t len, int64_t deadline_ms, const char **why);
/* whether any x11 op ran in this program */
bool x11_used(void);
/* the "x11" result object as JSON text into buf (NUL-terminated, cut at
 * size); call before x11_program_end's state is reset by the next begin */
void x11_result_json(char *buf, size_t size);
/* the index of the op being run, for the event log (`x11 log`); the
 * final sync uses the op count */
void x11_set_op(int op_index);
/* print logged events to stderr, like the client's --trace */
void x11_set_trace(bool on);

/* `xfercheck` (see run.c): owners' text gets a header naming the owner
 * and its size, and the owners are followed (x11_xfer_owner) */
void x11_xfer_enable(void);
/* read and serve every live connection's events, without waiting */
void x11_xfer_pump(int64_t deadline_ms);
/* owner id (from a header): *intact if it answers in full and nothing
 * about it changed; *gone_ms when it went away owning the selection, or
 * -1. False: no such owner. */
bool x11_xfer_owner(int id, bool *intact, int64_t *gone_ms);
/* when every owner is gone (none replaced with a window manager's
 * request unfinished): the newest time one went away owning the
 * selection, else -1 */
int64_t x11_xfer_all_gone(void);
/* killserver or killwm ran */
bool x11_xfer_server_changed(void);
/* whether an owner lost the selection with a window manager's request
 * unfinished (then no transfer check after the program: that request
 * may never end) */
bool x11_xfer_orphaned(void);
/* more owners than the checks follow (then no checks) */
bool x11_xfer_full(void);
/* re-read from the X server which owners still own their selection */
void x11_xfer_refresh(int64_t deadline_ms);
/* transfer-sized windows: at the first connect (-2 none yet, -1 failed),
 * and counted now on a fresh connection (-1 failed) */
int x11_xfer_base(void);
int x11_xfer_windows(int64_t deadline_ms);
/* a Wayland client set selection SEL ("CLIPBOARD" or "PRIMARY") */
void x11_xfer_displace(const char *sel);

#endif

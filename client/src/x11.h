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

#endif

/* Interface between the generic client and the compositor target linked
 * into it (targets/<name>/, selected with `make TARGET=<name>`).
 *
 * The `ctl "..."` operation hands its string to the target, which acts on
 * the compositor out of band: for sway it is an IPC command. The client
 * itself knows nothing about the compositor.
 *
 * Two halves, so that a standalone C reproducer can reuse the transport
 * without the policy:
 *   policy    (target_init, target_ctl_allowed): which commands the fuzzer
 *             may send at all. Client only.
 *   transport (target_program_*, target_ctl, target_checkpoint): deliver
 *             one command. Must depend on libc only; wlfz2c.py inlines it
 *             into reproducers.
 */
#ifndef WLFZ_TARGET_H
#define WLFZ_TARGET_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum ctl_result {
	CTL_OK,         /* delivered and accepted */
	CTL_FAILED,     /* delivered, the compositor reported failure */
	CTL_SKIPPED,    /* not delivered; *why is the skip reason */
	CTL_TIMEOUT,    /* no answer before the deadline */
};

/* target name, reported in the result JSON */
extern const char *const target_name;
/* default policy file name inside targets/<name>/, or NULL for none */
extern const char *const target_policy_file;

/* policy: load the policy file (NULL: none). Returns -1 if it was needed
 * and could not be read; ctl is then denied. */
int target_init(const char *policy_path);
/* policy: may `cmd` be sent? Sets *why to a skip reason when not. */
bool target_ctl_allowed(const char *cmd, size_t len, const char **why);

/* transport: per-program state (connections, counters) */
void target_program_begin(void);
void target_program_end(void);
/* transport: deliver one command, waiting at most until deadline_ms
 * (CLOCK_MONOTONIC milliseconds) */
enum ctl_result target_ctl(const char *cmd, size_t len, int64_t deadline_ms,
			   const char **why);
/* transport: record the compositor's state after op index `op` (-1: before
 * the first op; the program's op count: the final checkpoint, taken while
 * its clients are still connected), for the engine's --state-feedback. A no-op unless the target
 * supports it and the engine asked for it (sway: $WLFZ_STATE_OUT); it must
 * never change the program's results. */
void target_checkpoint(int op, int64_t deadline_ms);

#endif

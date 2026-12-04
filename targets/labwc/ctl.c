/* labwc target: no out-of-band control yet. labwc has no IPC socket, and
 * its runtime controls (SIGHUP / `labwc --reconfigure`, `--exit`) do not
 * act on windows, so every `ctl` op is skipped. See README.md for what a
 * fuzz-only control channel could use. */
#include "target.h"

const char *const target_name = "labwc";
const char *const target_policy_file = NULL;

int target_init(const char *policy_path)
{
	(void)policy_path;
	return 0;
}

bool target_ctl_allowed(const char *cmd, size_t len, const char **why)
{
	(void)cmd;
	(void)len;
	*why = "ctl_unavailable";
	return false;
}

void target_program_begin(void)
{
}

void target_program_end(void)
{
}

enum ctl_result target_ctl(const char *cmd, size_t len, int64_t deadline_ms,
			   const char **why)
{
	(void)cmd;
	(void)len;
	(void)deadline_ms;
	*why = "ctl_unavailable";
	return CTL_SKIPPED;
}

void target_checkpoint(int op, int64_t deadline_ms)
{
	(void)op;
	(void)deadline_ms;
}

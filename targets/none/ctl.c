/* Null target: no out-of-band control. Every `ctl` op is skipped, so
 * programs that use it still run against any compositor. */
#include "target.h"

const char *const target_name = "none";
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
	*why = "ctl_unsupported";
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
	*why = "ctl_unsupported";
	return CTL_SKIPPED;
}

void target_checkpoint(int op, int64_t deadline_ms)
{
	(void)op;
	(void)deadline_ms;
}

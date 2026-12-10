/* wlfz-client [--result FILE] [--trace] [--checkpoint] PROGRAM.wlfz [PROGRAM2.wlfz ...] */
#define _GNU_SOURCE
#include <libgen.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "target.h"
#include "wlfz.h"

#ifdef __SANITIZE_ADDRESS__
/* libwayland-client creates proxies for new_id event args at read time;
 * when a protocol error arrives in the same read those events are never
 * dispatched and the proxies are never freed (wl_event_queue_release only
 * unrefs them). That is a libwayland leak on the error path, not ours.
 * Proxies we create (marshal/wl_proxy_create) are still leak-checked. */
const char *__lsan_default_suppressions(void);
const char *__lsan_default_suppressions(void)
{
	return "leak:wl_display_read_events\n";
}
#endif

static void usage(void)
{
	fprintf(stderr, "usage: wlfz-client [--result FILE] [--trace] [--ctl-policy FILE] "
		"[--checkpoint] [--interactive | PROGRAM.wlfz [PROGRAM2.wlfz ...]]\n");
	exit(EXIT_PARSE);
}

/* $WLFZ_CTL_POLICY, else the target's policy file in the source tree:
 * <repo>/client/build/wlfz-client -> <repo>/targets/<target>/<file> */
static char *default_policy(void)
{
	const char *env = getenv("WLFZ_CTL_POLICY");
	if (env && *env)
		return strdup(env);
	if (!target_policy_file)
		return NULL;
	char exe[PATH_MAX];
	ssize_t n = readlink("/proc/self/exe", exe, sizeof exe - 1);
	if (n <= 0)
		return NULL;
	exe[n] = '\0';
	char *d = dirname(exe);
	char *path = malloc(PATH_MAX);
	if (!path)
		return NULL;
	snprintf(path, PATH_MAX, "%s/../../targets/%s/%s", d, target_name, target_policy_file);
	return path;
}

int main(int argc, char **argv)
{
	struct run_opts o = {0};
	const char *result_path = NULL;
	char *policy = NULL;
	int first = 1;
	for (; first < argc; first++) {
		const char *a = argv[first];
		if (!strcmp(a, "--trace")) {
			o.trace = true;
		} else if (!strcmp(a, "--checkpoint")) {
			o.checkpoint = true;
		} else if (!strcmp(a, "--interactive")) {
			o.interactive = true;
		} else if (!strcmp(a, "--result")) {
			if (++first >= argc)
				usage();
			result_path = argv[first];
		} else if (!strcmp(a, "--ctl-policy")) {
			if (++first >= argc)
				usage();
			policy = strdup(argv[first]);
		} else if (!strcmp(a, "--")) {
			first++;
			break;
		} else if (a[0] == '-' && a[1]) {
			usage();
		} else {
			break;
		}
	}
	if (o.interactive ? (first < argc) : (first >= argc))
		usage();
	if (result_path) {
		o.result = fopen(result_path, "w");
		if (!o.result) {
			perror(result_path);
			return EXIT_INTERNAL;
		}
	}
	if (!policy)
		policy = default_policy();
	o.policy_path = policy;
	run_global_init(&o);

	int rc = EXIT_OK;
	bool parse_failed = false;
	if (o.interactive) {
		rc = run_interactive(&o);
	} else {
		for (int i = first; i < argc; i++) {
			struct program p;
			if (parse_program(argv[i], &p) < 0) {
				fprintf(stderr, "wlfz-client: %s: parse error: %s\n", argv[i], p.error);
				parse_failed = true;
			}
			int r = run_program(&p, &o);
			free_program(&p);
			if (r == EXIT_TIMEOUT || r == EXIT_CONNECT || r == EXIT_INTERNAL) {
				rc = r;
				break;
			}
			if (r == EXIT_PIXEL)
				rc = r;
		}
	}
	if ((rc == EXIT_OK || rc == EXIT_PIXEL) && parse_failed)
		rc = EXIT_PARSE;
	if (o.result && fclose(o.result) != 0 && rc == EXIT_OK)
		rc = EXIT_INTERNAL;
	free(policy);
	return rc;
}

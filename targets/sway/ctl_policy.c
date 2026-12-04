/* sway ctl policy: an allowlist of IPC commands (ctl_allowlist.txt), one
 * POSIX ERE per line, each implicitly anchored as ^(RE)$. Lines starting
 * with '#' and blank lines are ignored.
 * Defence in depth, applied before the regexes: commands containing
 * ';' ',' or any control/non-ASCII byte (sway command chaining / parser
 * confusion), or a denied keyword, are always rejected. */
#define _GNU_SOURCE
#include <regex.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include "target.h"

const char *const target_name = "sway";
const char *const target_policy_file = "ctl_allowlist.txt";

static regex_t *res;
static int nres;
static bool loaded;

/* "reload" is not denied: it re-reads the instance's own config file,
 * and the allowlist only has it as the whole command. */
static const char *const deny_words[] = {
	"exec", "exit", "bind", "include", "swaybg", "swaynag",
	"for_window", "bar", " bg ", "background", "input ",
};

int target_init(const char *path)
{
	loaded = true;
	FILE *f = path ? fopen(path, "r") : NULL;
	if (!f)
		return -1;
	char *line = NULL;
	size_t cap = 0;
	ssize_t n;
	int lineno = 0;
	while ((n = getline(&line, &cap, f)) >= 0) {
		lineno++;
		while (n && (line[n - 1] == '\n' || line[n - 1] == '\r'))
			line[--n] = '\0';
		if (!n || line[0] == '#')
			continue;
		char *pat = malloc(n + 8);
		if (!pat)
			break;
		snprintf(pat, n + 8, "^(%s)$", line);
		regex_t *nr = realloc(res, (nres + 1) * sizeof *res);
		if (!nr) {
			free(pat);
			break;
		}
		res = nr;
		if (regcomp(&res[nres], pat, REG_EXTENDED | REG_NOSUB) == 0)
			nres++;
		else
			fprintf(stderr, "wlfz-client: %s:%d: bad regex ignored\n", path, lineno);
		free(pat);
	}
	free(line);
	fclose(f);
	return 0;
}

bool target_ctl_allowed(const char *cmd, size_t len, const char **why)
{
	*why = "ctl_denied";
	if (!loaded || nres == 0 || len == 0 || len > 1024)
		return false;
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)cmd[i];
		if (c < 0x20 || c >= 0x7f || c == ';' || c == ',')
			return false;
	}
	if (strlen(cmd) != len)
		return false;
	for (size_t i = 0; i < sizeof deny_words / sizeof deny_words[0]; i++)
		if (strstr(cmd, deny_words[i]))
			return false;
	for (int i = 0; i < nres; i++)
		if (regexec(&res[i], cmd, 0, NULL, 0) == 0) {
			*why = NULL;
			return true;
		}
	return false;
}

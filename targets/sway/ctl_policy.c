/* sway ctl policy: an allowlist of IPC commands (ctl_allowlist.txt), one
 * POSIX ERE per line, each implicitly anchored as ^(RE)$. Lines starting
 * with '#' and blank lines are ignored.
 * A command may be a sway command list of up to CHAIN_MAX commands
 * joined by ',' (the next command keeps the criteria) or ';' (criteria
 * reset) outside double quotes (which must be balanced), as sway
 * splits them, the way users
 * write them in bindings and swaymsg calls; each
 * command of the list, without the spaces around it, must match on its
 * own.
 * Defence in depth, applied before the regexes: commands containing any
 * control/non-ASCII byte (parser confusion), or a denied keyword, are
 * always rejected. */
#define _GNU_SOURCE
#include <regex.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include "target.h"

const char *const target_name = "sway";
const char *const target_policy_file = "ctl_allowlist.txt";

#define CHAIN_MAX 3

static regex_t *res;
static int nres;
static bool loaded;

/* bind*, bar, input and output background commands are not denied:
 * the allowlist has them only with fixed keys, bars, devices, solid
 * colours and allowlisted bound commands (ctl_allowlist.txt).
 * "reload" is not denied: it re-reads the instance's own config file. */
static const char *const deny_words[] = {
	"exec", "exit", "include", "swaybg", "swaybar", "status_command",
	"swaynag", "for_window", "xkb_file",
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

static bool one_allowed(const char *cmd, size_t len)
{
	char buf[1025];
	while (len && cmd[0] == ' ')
		cmd++, len--;
	while (len && cmd[len - 1] == ' ')
		len--;
	if (!len)
		return false;
	memcpy(buf, cmd, len);
	buf[len] = '\0';
	for (int i = 0; i < nres; i++)
		if (regexec(&res[i], buf, 0, NULL, 0) == 0)
			return true;
	return false;
}

bool target_ctl_allowed(const char *cmd, size_t len, const char **why)
{
	*why = "ctl_denied";
	if (!loaded || nres == 0 || len == 0 || len > 1024)
		return false;
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)cmd[i];
		if (c < 0x20 || c >= 0x7f)
			return false;
	}
	if (strlen(cmd) != len)
		return false;
	for (size_t i = 0; i < sizeof deny_words / sizeof deny_words[0]; i++)
		if (strstr(cmd, deny_words[i]))
			return false;
	size_t start = 0;
	int n = 0;
	bool quoted = false;
	for (size_t i = 0; i <= len; i++) {
		if (i < len && cmd[i] == '"')
			quoted = !quoted;
		if (i < len && (quoted || (cmd[i] != ',' && cmd[i] != ';')))
			continue;
		if (++n > CHAIN_MAX || !one_allowed(cmd + start, i - start))
			return false;
		start = i + 1;
	}
	if (quoted)
		return false;
	*why = NULL;
	return true;
}

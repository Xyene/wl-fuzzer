/* sway ctl policy: an allowlist of IPC commands (ctl_allowlist.txt), one
 * POSIX ERE per line, each implicitly anchored as ^(RE)$. Lines starting
 * with '#' and blank lines are ignored.
 * Lines ending in " <CMD>" are binding prefixes whose bound command is
 * matched against the plain allowlist patterns (never recursively against
 * another binding, and never reload/output-power/create_output/synth/
 * input/bar).
 * A command may be a sway command list of up to CHAIN_MAX commands
 * joined by ',' (the next command keeps the criteria) or ';' (criteria
 * reset) outside double quotes (which must be balanced), as sway
 * splits them, the way users write them in bindings and swaymsg calls;
 * each command of the list, without the spaces around it, must match on
 * its own.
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
#define CMD_PLACEHOLDER " <CMD>"
#define CMD_PLACEHOLDER_LEN 6

static regex_t *res;
static int nres;
static regex_t *bind_res;
static int nbind_res;
static bool loaded;

/* bind*, bar, input and output background commands are not denied:
 * the allowlist has them only with fixed keys/buttons/switches/gestures,
 * virtual devices, solid colours and allowlisted bound commands
 * (ctl_allowlist.txt).
 * "reload" is not globally denied (top-level reload re-reads the
 * instance's own config file), but is denied inside bound commands. */
static const char *const deny_words[] = {
	"exec", "exit", "include", "swaybg", "swaybar", "status_command",
	"swaynag", "for_window", "xkb_file",
};

/* Top-level commands that must not run indirectly from a binding: prevents
 * nested bindings, reload loops, output power/disable/unplug/create storms,
 * synth recursion, and input/bar reconfiguration from key/mouse events. */
static bool bound_cmd_denied(const char *cmd)
{
	static const char *const deny_pfx[] = {
		"bind", "unbind", "reload", "create_output", "synth ",
		"input ", "bar ",
	};
	for (size_t i = 0; i < sizeof deny_pfx / sizeof deny_pfx[0]; i++)
		if (strncmp(cmd, deny_pfx[i], strlen(deny_pfx[i])) == 0)
			return true;
	if (strncmp(cmd, "output ", 7) == 0 &&
	    (strstr(cmd, " power") || strstr(cmd, " dpms") ||
	     strstr(cmd, " disable") || strstr(cmd, " enable") ||
	     strstr(cmd, " toggle") || strstr(cmd, " unplug")))
		return true;
	return false;
}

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
		bool is_bind = n > CMD_PLACEHOLDER_LEN &&
			strcmp(line + n - CMD_PLACEHOLDER_LEN, CMD_PLACEHOLDER) == 0;
		char *pat = malloc(n + 8);
		if (!pat)
			break;
		if (is_bind) {
			/* Keep the space before <CMD>; match prefix only. */
			size_t plen = (size_t)n - (CMD_PLACEHOLDER_LEN - 1);
			snprintf(pat, n + 8, "^(%.*s)", (int)plen, line);
			regex_t *nr = realloc(bind_res, (nbind_res + 1) * sizeof *bind_res);
			if (!nr) {
				free(pat);
				break;
			}
			bind_res = nr;
			if (regcomp(&bind_res[nbind_res], pat, REG_EXTENDED) == 0)
				nbind_res++;
			else
				fprintf(stderr, "wlfz-client: %s:%d: bad regex ignored\n", path, lineno);
		} else {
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
		}
		free(pat);
	}
	free(line);
	fclose(f);
	return 0;
}

static bool match_plain(const char *buf)
{
	for (int i = 0; i < nres; i++)
		if (regexec(&res[i], buf, 0, NULL, 0) == 0)
			return true;
	return false;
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
	if (match_plain(buf))
		return true;
	for (int i = 0; i < nbind_res; i++) {
		regmatch_t pm;
		if (regexec(&bind_res[i], buf, 1, &pm, 0) == 0 && pm.rm_so == 0) {
			const char *sub = buf + pm.rm_eo;
			while (*sub == ' ')
				sub++;
			if (*sub && !bound_cmd_denied(sub) && match_plain(sub))
				return true;
		}
	}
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

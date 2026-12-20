/* Parser for the *.wlfz program format (see client/README.md). Purely syntactic: name
 * resolution, signatures and versions are checked at execution time. */
#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "wlfz.h"

const char *udmabuf_dev_path(void)
{
	const char *p = getenv("WLFZ_UDMABUF_DEV");
	return (p && *p) ? p : "/dev/udmabuf";
}

const char *drm_render_dev_path(void)
{
	const char *p = getenv("WLFZ_DRM_RENDER_DEV");
	return (p && *p) ? p : "/dev/dri/renderD128";
}

#define MAX_FILE_BYTES (16u << 20)

struct pstate {
	struct program *p;
	int line;
	char err[256];
};

static int perr(struct pstate *ps, const char *fmt, ...)
{
	va_list ap;
	int n = snprintf(ps->err, sizeof ps->err, "line %d: ", ps->line);
	va_start(ap, fmt);
	if (n > 0 && (size_t)n < sizeof ps->err)
		vsnprintf(ps->err + n, sizeof ps->err - n, fmt, ap);
	va_end(ap);
	return -1;
}

static void *xcalloc(size_t n, size_t s)
{
	void *p = calloc(n ? n : 1, s ? s : 1);
	if (!p) {
		fprintf(stderr, "wlfz-client: out of memory\n");
		exit(EXIT_INTERNAL);
	}
	return p;
}

static char *xstrndup(const char *s, size_t n)
{
	char *r = xcalloc(n + 1, 1);
	memcpy(r, s, n);
	return r;
}

static bool is_name(const char *s, size_t n)
{
	if (n == 0 || n > 128)
		return false;
	if (!(isalpha((unsigned char)s[0]) || s[0] == '_'))
		return false;
	for (size_t i = 1; i < n; i++)
		if (!(isalnum((unsigned char)s[i]) || s[i] == '_'))
			return false;
	return true;
}

static bool is_namez(const char *s) { return is_name(s, strlen(s)); }

/* integer: decimal or 0x hex, optional sign; truncated to 32 bits */
static bool parse_num(const char *s, int64_t lo, int64_t hi, int64_t *out)
{
	if (!*s)
		return false;
	const char *q = s;
	bool neg = false;
	if (*q == '-' || *q == '+') {
		neg = *q == '-';
		q++;
	}
	int base = 10;
	if (q[0] == '0' && (q[1] == 'x' || q[1] == 'X')) {
		base = 16;
		q += 2;
	}
	if (!*q)
		return false;
	for (const char *c = q; *c; c++)
		if (!(base == 16 ? isxdigit((unsigned char)*c) : isdigit((unsigned char)*c)))
			return false;
	errno = 0;
	unsigned long long v = strtoull(q, NULL, base);
	if (errno == ERANGE || v > (1ull << 62))
		v = (1ull << 62);
	int64_t r = neg ? -(int64_t)v : (int64_t)v;
	if (r < lo || r > hi)
		return false;
	*out = r;
	return true;
}

static bool parse_u64(const char *s, uint64_t *out)
{
	if (!*s)
		return false;
	const char *q = s;
	int base = 10;
	if (q[0] == '0' && (q[1] == 'x' || q[1] == 'X')) {
		base = 16;
		q += 2;
	}
	if (!*q)
		return false;
	for (const char *c = q; *c; c++)
		if (!(base == 16 ? isxdigit((unsigned char)*c) : isdigit((unsigned char)*c)))
			return false;
	errno = 0;
	unsigned long long v = strtoull(q, NULL, base);
	if (errno == ERANGE)
		return false;
	*out = (uint64_t)v;
	return true;
}

static int hexval(char c)
{
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

static int parse_hex(struct pstate *ps, const char *s, uint8_t **out, size_t *outlen)
{
	size_t n = strlen(s);
	if (n % 2)
		return perr(ps, "odd-length hex");
	if (n / 2 > MAX_TOKEN_BYTES)
		return perr(ps, "hex too long");
	uint8_t *b = xcalloc(n / 2 + 1, 1);
	for (size_t i = 0; i < n / 2; i++) {
		int h = hexval(s[2 * i]), l = hexval(s[2 * i + 1]);
		if (h < 0 || l < 0) {
			free(b);
			return perr(ps, "bad hex digit");
		}
		b[i] = (uint8_t)(h << 4 | l);
	}
	*out = b;
	*outlen = n / 2;
	return 0;
}

/* decode a "..." literal (s points at the opening quote, which must close
 * exactly at the end of the token) */
static int parse_quoted(struct pstate *ps, const char *s, char **out, size_t *outlen)
{
	size_t n = strlen(s);
	if (n < 2 || s[0] != '"' || s[n - 1] != '"')
		return perr(ps, "expected quoted string");
	char *b = xcalloc(n, 1);
	size_t o = 0;
	for (size_t i = 1; i < n - 1; i++) {
		char c = s[i];
		if (c == '"') {
			free(b);
			return perr(ps, "stray quote in string");
		}
		if (c != '\\') {
			b[o++] = c;
			continue;
		}
		if (++i >= n - 1) {
			free(b);
			return perr(ps, "dangling backslash");
		}
		switch (s[i]) {
		case 'n': b[o++] = '\n'; break;
		case 't': b[o++] = '\t'; break;
		case 'r': b[o++] = '\r'; break;
		case '0': b[o++] = '\0'; break;
		case '\\': b[o++] = '\\'; break;
		case '"': b[o++] = '"'; break;
		case '\'': b[o++] = '\''; break;
		case 'x': {
			int h = i + 1 < n - 1 ? hexval(s[i + 1]) : -1;
			int l = i + 2 < n - 1 ? hexval(s[i + 2]) : -1;
			if (h < 0 || l < 0) {
				free(b);
				return perr(ps, "bad \\x escape");
			}
			b[o++] = (char)(h << 4 | l);
			i += 2;
			break;
		}
		default:
			free(b);
			return perr(ps, "unknown escape \\%c", s[i]);
		}
	}
	if (o > MAX_TOKEN_BYTES) {
		free(b);
		return perr(ps, "string too long");
	}
	*out = b;
	*outlen = o;
	return 0;
}

/* Split a line into tokens; quotes may appear anywhere inside a token and
 * protect whitespace. A token starting with '#' starts a comment. */
static int tokenize(struct pstate *ps, char *line, char ***toks, int *ntok)
{
	int cap = 8, n = 0;
	char **t = xcalloc(cap, sizeof *t);
	char *c = line;
	for (;;) {
		while (*c == ' ' || *c == '\t' || *c == '\r' || *c == '\v' || *c == '\f')
			c++;
		if (!*c || *c == '#')
			break;
		char *start = c;
		bool inq = false;
		while (*c && (inq || !(*c == ' ' || *c == '\t' || *c == '\r' || *c == '\v' || *c == '\f'))) {
			if (inq && *c == '\\' && c[1]) {
				c += 2;
				continue;
			}
			if (*c == '"')
				inq = !inq;
			c++;
		}
		if (inq) {
			free(t);
			return perr(ps, "unterminated string");
		}
		if (n == cap) {
			cap *= 2;
			char **nt = realloc(t, cap * sizeof *t);
			if (!nt) {
				free(t);
				return perr(ps, "oom");
			}
			t = nt;
		}
		t[n++] = start;
		if (*c)
			*c++ = '\0';
	}
	*toks = t;
	*ntok = n;
	return 0;
}

static int parse_client(struct pstate *ps, const char *s, int *out)
{
	if (s[0] == 'c' && s[1] >= '0' && s[1] <= '3' && s[2] == '\0') {
		*out = s[1] - '0';
		return 0;
	}
	return perr(ps, "bad client '%.32s' (c0..c3)", s);
}

/* $ev:NAME.EVENT.IDX */
static int parse_ev(struct pstate *ps, const char *s, struct arg *a)
{
	const char *d1 = strchr(s, '.');
	const char *d2 = d1 ? strchr(d1 + 1, '.') : NULL;
	int64_t idx;
	if (!d1 || !d2 || !is_name(s, d1 - s) || !is_name(d1 + 1, d2 - d1 - 1) ||
	    !parse_num(d2 + 1, 0, MAX_ARGS, &idx))
		return perr(ps, "bad $ev reference");
	a->src = V_EV;
	a->str = xstrndup(s, d1 - s);
	a->ev_event = xstrndup(d1 + 1, d2 - d1 - 1);
	a->ev_idx = (int)idx;
	return 0;
}

static int parse_fixed(const char *s, uint32_t *out)
{
	char *end;
	if (!*s)
		return -1;
	errno = 0;
	double d = strtod(s, &end);
	if (*end)
		return -1;
	if (!isfinite(d))
		d = 0;
	double v = d * 256.0;
	if (v > 2147483647.0) v = 2147483647.0;
	if (v < -2147483648.0) v = -2147483648.0;
	*out = (uint32_t)(int32_t)llround(v);
	return 0;
}

static bool parse_argb(const char *s, uint32_t *out)
{
	size_t n = strlen(s);
	if (n != 6 && n != 8)
		return false;
	uint32_t v = 0;
	for (size_t i = 0; i < n; i++) {
		int h = hexval(s[i]);
		if (h < 0)
			return false;
		v = (v << 4) | (uint32_t)h;
	}
	if (n == 6)
		v |= 0xff000000u;
	*out = v;
	return true;
}

static bool parse_dims(const char *s, uint32_t *w, uint32_t *h)
{
	const char *x = strchr(s, 'x');
	if (!x)
		return false;
	char wb[32];
	size_t wl = (size_t)(x - s);
	if (wl == 0 || wl >= sizeof wb)
		return false;
	memcpy(wb, s, wl);
	wb[wl] = '\0';
	int64_t wi, hi;
	if (!parse_num(wb, 1, 16384, &wi) || !parse_num(x + 1, 1, 16384, &hi))
		return false;
	if ((uint64_t)wi * (uint64_t)hi * 4ull > MAX_SHM_ONE)
		return false;
	*w = (uint32_t)wi;
	*h = (uint32_t)hi;
	return true;
}

static int parse_shm_pattern(struct pstate *ps, const char *s, struct arg *a)
{
	char buf[160];
	if (strlen(s) >= sizeof buf)
		return perr(ps, "shm pattern too long");
	strcpy(buf, s);
	char *parts[8];
	int np = 0;
	for (char *p = buf; p && np < 8; ) {
		parts[np++] = p;
		char *c = strchr(p, ':');
		if (c) {
			*c = '\0';
			p = c + 1;
		} else {
			p = NULL;
		}
	}
	if (np < 2)
		return perr(ps, "bad shm pattern '%.32s'", s);
	if (!parse_dims(parts[1], &a->fd_w, &a->fd_h))
		return perr(ps, "bad shm pattern dimensions '%.32s'", parts[1]);
	a->fd_size = a->fd_w * a->fd_h * 4u;
	if (!strcmp(parts[0], "solid")) {
		if (np != 3 || !parse_argb(parts[2], &a->fd_colors[0]))
			return perr(ps, "h:shm:solid:WxH:[AA]RRGGBB");
		a->fd_pat = SHM_PAT_SOLID;
		return 0;
	}
	if (!strcmp(parts[0], "quad")) {
		a->fd_colors[0] = 0xffff0000u;
		a->fd_colors[1] = 0xff00ff00u;
		a->fd_colors[2] = 0xff0000ffu;
		a->fd_colors[3] = 0xffffff00u;
		if (np == 6) {
			for (int i = 0; i < 4; i++)
				if (!parse_argb(parts[2 + i], &a->fd_colors[i]))
					return perr(ps, "bad quad color '%.32s'", parts[2 + i]);
		} else if (np != 2) {
			return perr(ps, "h:shm:quad:WxH[:TL:TR:BL:BR]");
		}
		a->fd_pat = SHM_PAT_QUAD;
		return 0;
	}
	if (!strcmp(parts[0], "checker")) {
		a->fd_cell = 8;
		a->fd_colors[0] = 0xffffffffu;
		a->fd_colors[1] = 0xff000000u;
		if (np >= 3) {
			int64_t cell;
			if (!parse_num(parts[2], 1, 65536, &cell))
				return perr(ps, "bad checker cell size '%.32s'", parts[2]);
			a->fd_cell = (uint32_t)cell;
		}
		if (np == 5) {
			if (!parse_argb(parts[3], &a->fd_colors[0]) ||
			    !parse_argb(parts[4], &a->fd_colors[1]))
				return perr(ps, "bad checker colors");
		} else if (np != 2 && np != 3) {
			return perr(ps, "h:shm:checker:WxH[:CELL[:C1:C2]]");
		}
		a->fd_pat = SHM_PAT_CHECKER;
		return 0;
	}
	return perr(ps, "unknown shm pattern '%.32s'", parts[0]);
}

static int parse_arg(struct pstate *ps, const char *t, struct arg *a)
{
	memset(a, 0, sizeof *a);
	const char *v = strchr(t, ':');
	if (!v)
		return perr(ps, "bad argument '%.32s'", t);
	size_t plen = v - t;
	v++;
#define PFX(x) (plen == strlen(x) && !strncmp(t, x, plen))
	if (PFX("i") || PFX("u") || PFX("f")) {
		a->kind = PFX("i") ? A_INT : PFX("u") ? A_UINT : A_FIXED;
		if (!strcmp(v, "$serial")) {
			a->src = V_SERIAL;
			return 0;
		}
		if (!strcmp(v, "$keymap_size")) {
			a->src = V_KEYMAP_SIZE;
			return 0;
		}
		if (!strncmp(v, "$ev:", 4))
			return parse_ev(ps, v + 4, a);
		if (!strncmp(v, "$ev!:", 5)) {
			a->once = true;
			return parse_ev(ps, v + 5, a);
		}
		if (a->kind == A_FIXED) {
			if (parse_fixed(v, &a->num))
				return perr(ps, "bad fixed '%.32s'", v);
			return 0;
		}
		int64_t n;
		if (!parse_num(v, -(1ll << 62), 1ll << 62, &n))
			return perr(ps, "bad number '%.32s'", v);
		a->num = (uint32_t)(uint64_t)n;
		return 0;
	}
	if (PFX("s")) {
		a->kind = A_STR;
		if (!strcmp(v, "null")) {
			a->src = V_NULL;
			return 0;
		}
		if (!strncmp(v, "$ev:", 4))
			return parse_ev(ps, v + 4, a);
		if (!strncmp(v, "$ev!:", 5)) {
			a->once = true;
			return parse_ev(ps, v + 5, a);
		}
		if (v[0] == '"')
			return parse_quoted(ps, v, &a->str, &a->len);
		/* bare word: literal text */
		a->len = strlen(v);
		if (a->len > MAX_TOKEN_BYTES)
			return perr(ps, "string too long");
		a->str = xstrndup(v, a->len);
		return 0;
	}
	if (PFX("a")) {
		a->kind = A_ARRAY;
		return parse_hex(ps, v, &a->data, &a->len);
	}
	if (PFX("o")) {
		a->kind = A_OBJ;
		if (!strcmp(v, "null")) {
			a->src = V_NULL;
			return 0;
		}
		if (v[0] == '#') {
			int64_t n;
			if (!parse_num(v + 1, 0, 0xffffffffll, &n))
				return perr(ps, "bad raw id");
			a->src = V_RAWID;
			a->num = (uint32_t)n;
			return 0;
		}
		if (!strncmp(v, "$new:", 5)) {
			const char *c = strchr(v + 5, ':');
			int64_t k;
			if (!c || !is_name(v + 5, c - v - 5) || !parse_num(c + 1, 0, 1 << 20, &k))
				return perr(ps, "bad $new reference");
			a->src = V_NEWOBJ;
			a->str = xstrndup(v + 5, c - v - 5);
			a->ev_idx = (int)k;
			return 0;
		}
		if (!strncmp(v, "$ev:", 4))
			return parse_ev(ps, v + 4, a);
		if (!strncmp(v, "$ev!:", 5)) {
			a->once = true;
			return parse_ev(ps, v + 5, a);
		}
		if (!is_namez(v))
			return perr(ps, "bad object name '%.32s'", v);
		a->str = xstrndup(v, strlen(v));
		return 0;
	}
	if (PFX("new")) {
		a->kind = A_NEWID;
		const char *c1 = strchr(v, ':');
		if (!c1) {
			if (!is_namez(v))
				return perr(ps, "bad new_id name");
			a->str = xstrndup(v, strlen(v));
			return 0;
		}
		const char *c2 = strchr(c1 + 1, ':');
		int64_t ver;
		if (!c2 || !is_name(v, c1 - v) || !is_name(c1 + 1, c2 - c1 - 1) ||
		    !parse_num(c2 + 1, 0, 0xffffffffll, &ver))
			return perr(ps, "bad new:NAME:IFACE:VER");
		a->str = xstrndup(v, c1 - v);
		a->new_iface = xstrndup(c1 + 1, c2 - c1 - 1);
		a->new_ver = (uint32_t)ver;
		return 0;
	}
	if (PFX("h")) {
		a->kind = A_FD;
		static const struct { const char *n; enum fd_kind k; } simple[] = {
			{"keymap", FD_KEYMAP}, {"devnull", FD_DEVNULL}, {"pipe_r", FD_PIPE_R},
			{"pipe_w", FD_PIPE_W}, {"closed", FD_CLOSED}, {"listen_sock", FD_LISTEN_SOCK},
			{"pipe_w_slow", FD_PIPE_W_SLOW},
		};
		for (size_t i = 0; i < sizeof simple / sizeof simple[0]; i++)
			if (!strcmp(v, simple[i].n)) {
				a->fdk = simple[i].k;
				return 0;
			}
		bool ro = !strncmp(v, "shm_ro:", 7);
		if (ro || !strncmp(v, "shm:", 4)) {
			a->fdk = ro ? FD_SHM_RO : FD_SHM;
			const char *spec = v + (ro ? 7 : 4);
			if (isalpha((unsigned char)spec[0]))
				return parse_shm_pattern(ps, spec, a);
			char buf[64];
			snprintf(buf, sizeof buf, "%s", spec);
			char *c = strchr(buf, ':');
			if (c) {
				*c++ = '\0';
				if (ro || strlen(c) < 1 || strlen(c) > 2 || hexval(c[0]) < 0 ||
				    (c[1] && hexval(c[1]) < 0))
					return perr(ps, "bad shm fill byte");
				a->fd_byte = (uint8_t)strtoul(c, NULL, 16);
			}
			int64_t sz;
			if (!parse_num(buf, 0, MAX_SHM_ONE, &sz))
				return perr(ps, "bad shm size (0..16MiB)");
			a->fd_size = (uint32_t)sz;
			return 0;
		}
		if (!strncmp(v, "udmabuf:", 8)) {
			const char *spec = v + 8;
			char buf[64];
			if (strlen(spec) >= sizeof buf)
				return perr(ps, "bad udmabuf spec");
			snprintf(buf, sizeof buf, "%s", spec);
			char *c = strchr(buf, ':');
			if (c) {
				*c++ = '\0';
				if (strlen(c) < 1 || strlen(c) > 2 || hexval(c[0]) < 0 ||
				    (c[1] && hexval(c[1]) < 0))
					return perr(ps, "bad udmabuf fill byte");
				a->fd_byte = (uint8_t)strtoul(c, NULL, 16);
			}
			int64_t sz;
			if (!parse_num(buf, 1, MAX_SHM_ONE, &sz))
				return perr(ps, "bad udmabuf size (1..16MiB)");
			const char *dev = udmabuf_dev_path();
			int ufd = open(dev, O_RDWR | O_CLOEXEC);
			if (ufd < 0)
				return perr(ps, "h:udmabuf requires %s: %s", dev, strerror(errno));
			close(ufd);
			a->fdk = FD_UDMABUF;
			a->fd_size = (uint32_t)sz;
			return 0;
		}
		if (!strcmp(v, "syncobj") || !strncmp(v, "syncobj:", 8)) {
			a->fdk = FD_SYNCOBJ;
			if (v[7] == ':') {
				uint64_t pt;
				if (!parse_u64(v + 8, &pt))
					return perr(ps, "bad syncobj point '%.32s'", v + 8);
				a->fd_has_point = true;
				a->fd_point = pt;
			}
			return 0;
		}
		if (v[0] == '$') {
			if (!is_namez(v + 1))
				return perr(ps, "bad named fd '%.32s'", v);
			a->fdk = FD_NAMED;
			a->str = xstrndup(v + 1, strlen(v + 1));
			return 0;
		}
		return perr(ps, "bad fd kind '%.32s'", v);
	}
#undef PFX
	return perr(ps, "unknown argument prefix in '%.32s'", t);
}

static int parse_args(struct pstate *ps, struct op *op, char **toks, int n)
{
	if (n > MAX_ARGS)
		return perr(ps, "too many args");
	op->args = xcalloc(n, sizeof *op->args);
	op->nargs = n;
	for (int i = 0; i < n; i++)
		if (parse_arg(ps, toks[i], &op->args[i]))
			return -1;
	return 0;
}

static int parse_op(struct pstate *ps, struct op *op, char **t, int n)
{
	const char *k = t[0];
	op->raw_target_id = -1;
	op->line = ps->line;
	if (!strcmp(k, "connect") || !strcmp(k, "disconnect") || !strcmp(k, "roundtrip") ||
	    !strcmp(k, "dispatch")) {
		op->kind = !strcmp(k, "connect") ? OP_CONNECT :
			   !strcmp(k, "disconnect") ? OP_DISCONNECT :
			   !strcmp(k, "roundtrip") ? OP_ROUNDTRIP : OP_DISPATCH;
		/* connect cN sec: through the program's newest h:listen_sock */
		if (op->kind == OP_CONNECT && n == 3 && !strcmp(t[2], "sec"))
			op->sec = true;
		else if (n != 2)
			return perr(ps, "%s takes one client", k);
		return parse_client(ps, t[1], &op->client);
	}
	if (!strcmp(k, "name")) {
		/* name NAME o:$ev:OBJ.EVENT.IDX */
		op->kind = OP_NAME;
		if (n != 3 || !is_namez(t[1]))
			return perr(ps, "name NAME o:$ev:OBJ.EVENT.IDX");
		op->name = xstrndup(t[1], strlen(t[1]));
		if (parse_args(ps, op, t + 2, 1))
			return -1;
		if (op->args[0].kind != A_OBJ || op->args[0].src != V_EV)
			return perr(ps, "name NAME o:$ev:OBJ.EVENT.IDX");
		return 0;
	}
	if (!strcmp(k, "sendsize")) {
		op->kind = OP_SENDSIZE;
		int64_t b;
		if ((n != 3 && !(n == 4 && !strcmp(t[3], "hold"))) ||
		    !parse_num(t[2], 0, MAX_SEND_BYTES, &b))
			return perr(ps, "sendsize cN BYTES [hold] (0..%d)", MAX_SEND_BYTES);
		op->ms = (int)b;
		op->bang = n == 4;
		return parse_client(ps, t[1], &op->client);
	}
	if (!strcmp(k, "bind") || !strcmp(k, "bind!")) {
		op->kind = OP_BIND;
		op->bang = k[4] == '!';
		if (n != 5)
			return perr(ps, "bind cN NAME IFACE[@K] VER");
		if (parse_client(ps, t[1], &op->client))
			return -1;
		if (!is_namez(t[2]))
			return perr(ps, "bad name");
		op->name = xstrndup(t[2], strlen(t[2]));
		char *at = strchr(t[3], '@');
		size_t il = at ? (size_t)(at - t[3]) : strlen(t[3]);
		if (!is_name(t[3], il))
			return perr(ps, "bad interface");
		op->iface = xstrndup(t[3], il);
		if (at) {
			int64_t kk;
			if (!parse_num(at + 1, 0, 1 << 16, &kk))
				return perr(ps, "bad @K");
			op->k = (int)kk;
		}
		int64_t v;
		if (!parse_num(t[4], 0, 0xffffffffll, &v))
			return perr(ps, "bad version");
		op->ver = (uint32_t)v;
		return 0;
	}
	if (!strcmp(k, "req")) {
		op->kind = OP_REQ;
		if (n < 2)
			return perr(ps, "req NAME.REQUEST ARG*");
		char *dot = strchr(t[1], '.');
		if (!dot || !is_name(t[1], dot - t[1]) || !is_namez(dot + 1))
			return perr(ps, "req target must be NAME.REQUEST");
		op->name = xstrndup(t[1], dot - t[1]);
		op->reqname = xstrndup(dot + 1, strlen(dot + 1));
		return parse_args(ps, op, t + 2, n - 2);
	}
	if (!strcmp(k, "rawreq")) {
		op->kind = OP_RAWREQ;
		if (n < 3)
			return perr(ps, "rawreq NAME OPCODE ARG*");
		char *hash = strchr(t[1], '#');
		if (hash) {
			/* extension: cN#ID targets a raw object id on client N */
			int64_t id;
			*hash = '\0';
			if (parse_client(ps, t[1], &op->client) || !parse_num(hash + 1, 0, 0xffffffffll, &id))
				return perr(ps, "bad cN#ID target");
			op->raw_target_id = (int)(uint32_t)id;
			op->name = NULL;
		} else {
			if (!is_namez(t[1]))
				return perr(ps, "bad name");
			op->name = xstrndup(t[1], strlen(t[1]));
		}
		int64_t oc;
		if (!parse_num(t[2], 0, 0xffff, &oc))
			return perr(ps, "bad opcode (0..65535)");
		op->opcode = (uint32_t)oc;
		return parse_args(ps, op, t + 3, n - 3);
	}
	if (!strcmp(k, "raw")) {
		op->kind = OP_RAW;
		if (n != 3)
			return perr(ps, "raw cN HEX");
		if (parse_client(ps, t[1], &op->client))
			return -1;
		return parse_hex(ps, t[2], &op->bytes, &op->nbytes);
	}
	/* "ipc" is the old name of "ctl": accepted so that programs from
	 * earlier campaigns replay with all their ops */
	if (!strcmp(k, "ctl") || !strcmp(k, "ipc")) {
		op->kind = OP_CTL;
		if (n != 2)
			return perr(ps, "ctl \"COMMAND\"");
		char *s;
		size_t l;
		if (parse_quoted(ps, t[1], &s, &l))
			return -1;
		op->bytes = (uint8_t *)s;
		op->nbytes = l;
		return 0;
	}
	if (!strcmp(k, "x11")) {
		/* the sub-command is interpreted by x11.c: keep its tokens */
		op->kind = OP_X11;
		if (n < 2)
			return perr(ps, "x11 SUBCOMMAND ARGS...");
		size_t l = 0;
		for (int i = 1; i < n; i++)
			l += strlen(t[i]) + 1;
		char *s = xcalloc(l + 1, 1);
		for (int i = 1; i < n; i++) {
			strcat(s, t[i]);
			if (i + 1 < n)
				strcat(s, " ");
		}
		op->bytes = (uint8_t *)s;
		op->nbytes = strlen(s);
		return 0;
	}
	if (!strcmp(k, "drain") || !strcmp(k, "xfercheck")) {
		/* drain: slow readers (h:pipe_w_slow) read from now on;
		 * xfercheck: check the program's data transfers at its end */
		op->kind = k[0] == 'd' ? OP_DRAIN : OP_XFERCHECK;
		if (n != 1)
			return perr(ps, "%s takes no arguments", k);
		return 0;
	}
	if (!strcmp(k, "wait")) {
		op->kind = OP_WAIT;
		int64_t ms;
		if (n != 2 || !parse_num(t[1], 0, 1 << 30, &ms))
			return perr(ps, "wait MS");
		op->ms = ms > 600 ? 600 : (int)ms;
		return 0;
	}
	if (!strcmp(k, "mark")) {
		op->kind = OP_MARK;
		op->client = -1;
		if (n < 2 || n > 3)
			return perr(ps, "mark NAME [cN]");
		size_t ml = strlen(t[1]);
		if (ml == 0 || ml > 128)
			return perr(ps, "bad mark name");
		for (size_t i = 0; i < ml; i++) {
			unsigned char ch = (unsigned char)t[1][i];
			if (!(isalnum(ch) || ch == '_' || ch == '-' || ch == '.'))
				return perr(ps, "bad mark name '%.32s'", t[1]);
		}
		op->name = xstrndup(t[1], ml);
		if (n == 3 && parse_client(ps, t[2], &op->client))
			return -1;
		return 0;
	}
	if (!strcmp(k, "shot")) {
		op->kind = OP_SHOT;
		int64_t out;
		if (n != 3 || !parse_num(t[1], 0, 63, &out))
			return perr(ps, "shot OUTPUT PATH");
		op->k = (int)out;
		op->path = xstrndup(t[2], strlen(t[2]));
		return 0;
	}
	if (!strcmp(k, "syncobj_signal")) {
		op->kind = OP_SYNCOBJ_SIGNAL;
		if (n != 3)
			return perr(ps, "syncobj_signal TARGET POINT");
		if (is_namez(t[1])) {
			op->name = xstrndup(t[1], strlen(t[1]));
			op->k = -1;
		} else {
			int64_t idx;
			if (!parse_num(t[1], 0, 1 << 16, &idx))
				return perr(ps, "bad syncobj target '%.32s'", t[1]);
			op->k = (int)idx;
		}
		if (!parse_u64(t[2], &op->u64))
			return perr(ps, "bad syncobj point '%.32s'", t[2]);
		return 0;
	}
	if (!strcmp(k, "fd_shm")) {
		op->kind = OP_FD_SHM;
		op->k = -1;
		if ((n != 3 && n != 4) || !is_namez(t[1]))
			return perr(ps, "fd_shm NAME SIZE [BYTE] | fd_shm NAME keymap");
		op->name = xstrndup(t[1], strlen(t[1]));
		if (n == 3 && !strcmp(t[2], "keymap")) {
			op->bang = true;
			return 0;
		}
		int64_t sz;
		if (!parse_num(t[2], 0, MAX_SHM_ONE, &sz))
			return perr(ps, "bad fd_shm size (0..16MiB)");
		op->u64 = (uint64_t)sz;
		if (n == 4) {
			if (strlen(t[3]) < 1 || strlen(t[3]) > 2 || hexval(t[3][0]) < 0 ||
			    (t[3][1] && hexval(t[3][1]) < 0))
				return perr(ps, "bad fd_shm fill byte");
			op->k = (int)strtoul(t[3], NULL, 16);
		}
		return 0;
	}
	if (!strcmp(k, "fd_trunc")) {
		op->kind = OP_FD_TRUNC;
		int64_t sz;
		if (n != 3 || !is_namez(t[1]) || !parse_num(t[2], 0, MAX_SHM_ONE, &sz))
			return perr(ps, "fd_trunc NAME NEW_SIZE (0..16MiB)");
		op->name = xstrndup(t[1], strlen(t[1]));
		op->u64 = (uint64_t)sz;
		return 0;
	}
	if (!strcmp(k, "fd_grow")) {
		op->kind = OP_FD_GROW;
		op->k = -1;
		int64_t sz;
		if ((n != 3 && n != 4) || !is_namez(t[1]) || !parse_num(t[2], 0, MAX_SHM_ONE, &sz))
			return perr(ps, "fd_grow NAME NEW_SIZE [BYTE] (0..16MiB)");
		op->name = xstrndup(t[1], strlen(t[1]));
		op->u64 = (uint64_t)sz;
		if (n == 4) {
			if (strlen(t[3]) < 1 || strlen(t[3]) > 2 || hexval(t[3][0]) < 0 ||
			    (t[3][1] && hexval(t[3][1]) < 0))
				return perr(ps, "bad fd_grow fill byte");
			op->k = (int)strtoul(t[3], NULL, 16);
		}
		return 0;
	}
	if (!strcmp(k, "fd_write")) {
		op->kind = OP_FD_WRITE;
		op->k = -1;
		int64_t off;
		if ((n != 4 && n != 5) || !is_namez(t[1]) || !parse_num(t[2], 0, MAX_SHM_ONE, &off))
			return perr(ps, "fd_write NAME OFFSET (LEN BYTE | a:HEX)");
		op->name = xstrndup(t[1], strlen(t[1]));
		op->u64 = (uint64_t)off;
		if (n == 4) {
			if (strncmp(t[3], "a:", 2))
				return perr(ps, "fd_write NAME OFFSET a:HEX");
			if (parse_hex(ps, t[3] + 2, &op->bytes, &op->nbytes))
				return -1;
			if ((uint64_t)off + op->nbytes > MAX_SHM_ONE)
				return perr(ps, "fd_write past 16MiB");
			return 0;
		}
		int64_t len;
		if (!parse_num(t[3], 0, MAX_SHM_ONE, &len))
			return perr(ps, "bad fd_write length (0..16MiB)");
		if (strlen(t[4]) < 1 || strlen(t[4]) > 2 || hexval(t[4][0]) < 0 ||
		    (t[4][1] && hexval(t[4][1]) < 0))
			return perr(ps, "bad fd_write fill byte");
		if ((uint64_t)off + (uint64_t)len > MAX_SHM_ONE)
			return perr(ps, "fd_write past 16MiB");
		op->ver = (uint32_t)len;
		op->k = (int)strtoul(t[4], NULL, 16);
		return 0;
	}
	if (!strcmp(k, "fd_close")) {
		op->kind = OP_FD_CLOSE;
		if (n != 2 || !is_namez(t[1]))
			return perr(ps, "fd_close NAME");
		op->name = xstrndup(t[1], strlen(t[1]));
		return 0;
	}
	return perr(ps, "unknown op '%.32s'", k);
}

static void free_arg(struct arg *a)
{
	free(a->str);
	free(a->data);
	free(a->ev_event);
	free(a->new_iface);
}

void free_op(struct op *op)
{
	for (int j = 0; j < op->nargs; j++)
		free_arg(&op->args[j]);
	free(op->args);
	free(op->name);
	free(op->iface);
	free(op->reqname);
	free(op->bytes);
	free(op->path);
	memset(op, 0, sizeof *op);
}

void free_program(struct program *p)
{
	for (int i = 0; i < p->nops; i++)
		free_op(&p->ops[i]);
	free(p->ops);
	free(p->error);
	p->ops = NULL;
	p->nops = 0;
	p->error = NULL;
}

int parse_op_line(const char *line, int lineno, struct op *out, bool *empty,
		  char *err, size_t errcap)
{
	struct pstate ps = {.line = lineno};
	*empty = false;
	memset(out, 0, sizeof *out);
	size_t len = strlen(line);
	if (len > MAX_TOKEN_BYTES * 2) {
		perr(&ps, "line too long");
		if (err && errcap)
			snprintf(err, errcap, "%s", ps.err);
		return -1;
	}
	char *copy = xstrndup(line, len);
	char **toks = NULL;
	int ntok = 0;
	int rc = tokenize(&ps, copy, &toks, &ntok);
	if (rc == 0 && ntok == 0) {
		*empty = true;
	} else if (rc == 0) {
		rc = parse_op(&ps, out, toks, ntok);
		if (rc)
			free_op(out);
	}
	free(toks);
	free(copy);
	if (rc && err && errcap)
		snprintf(err, errcap, "%s", ps.err);
	return rc;
}

int parse_program(const char *path, struct program *p)
{
	struct pstate ps = {.p = p};
	memset(p, 0, sizeof *p);
	p->path = path;
	FILE *f = fopen(path, "rb");
	if (!f) {
		snprintf(ps.err, sizeof ps.err, "cannot open: %s", strerror(errno));
		p->error = strdup(ps.err);
		return -1;
	}
	char *line = NULL;
	size_t cap = 0, total = 0;
	ssize_t len;
	int opcap = 0;
	int rc = 0;
	while ((len = getline(&line, &cap, f)) >= 0) {
		ps.line++;
		total += len;
		if (total > MAX_FILE_BYTES) {
			rc = perr(&ps, "program too large");
			break;
		}
		if (memchr(line, '\0', len)) {
			rc = perr(&ps, "NUL byte in program");
			break;
		}
		if (len && line[len - 1] == '\n')
			line[--len] = '\0';
		struct op op;
		bool empty = false;
		if (parse_op_line(line, ps.line, &op, &empty, ps.err, sizeof ps.err)) {
			rc = -1;
			break;
		}
		if (empty)
			continue;
		if (p->nops >= MAX_OPS) {
			free_op(&op);
			rc = perr(&ps, "more than %d ops", MAX_OPS);
			break;
		}
		if (p->nops == opcap) {
			opcap = opcap ? opcap * 2 : 64;
			struct op *no = realloc(p->ops, opcap * sizeof *no);
			if (!no) {
				free_op(&op);
				rc = perr(&ps, "oom");
				break;
			}
			p->ops = no;
		}
		p->ops[p->nops++] = op;
	}
	free(line);
	fclose(f);
	if (rc) {
		p->error = strdup(ps.err);
		return -1;
	}
	return 0;
}

/* Tiny JSON writer. Bytes >= 0x80 and control chars are escaped as \u00XX
 * so output is always valid ASCII JSON regardless of server input. */
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include "wlfz.h"

void jb_init(struct jbuf *b) { memset(b, 0, sizeof *b); }
void jb_free(struct jbuf *b) { free(b->s); memset(b, 0, sizeof *b); }

static void jb_reserve(struct jbuf *b, size_t n)
{
	if (b->len + n + 1 <= b->cap)
		return;
	size_t nc = b->cap ? b->cap : 256;
	while (nc < b->len + n + 1)
		nc *= 2;
	char *ns = realloc(b->s, nc);
	if (!ns) {
		fprintf(stderr, "wlfz-client: out of memory\n");
		exit(EXIT_INTERNAL);
	}
	b->s = ns;
	b->cap = nc;
}

void jb_raw(struct jbuf *b, const char *s)
{
	size_t n = strlen(s);
	jb_reserve(b, n);
	memcpy(b->s + b->len, s, n + 1);
	b->len += n;
}

void jb_fmt(struct jbuf *b, const char *fmt, ...)
{
	char tmp[512];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(tmp, sizeof tmp, fmt, ap);
	va_end(ap);
	jb_raw(b, tmp);
}

void jb_str(struct jbuf *b, const char *s, size_t n)
{
	jb_reserve(b, n * 6 + 2);
	char *o = b->s + b->len;
	*o++ = '"';
	for (size_t i = 0; i < n; i++) {
		unsigned char c = (unsigned char)s[i];
		if (c == '"' || c == '\\') {
			*o++ = '\\';
			*o++ = (char)c;
		} else if (c < 0x20 || c >= 0x7f) {
			static const char hx[] = "0123456789abcdef";
			*o++ = '\\'; *o++ = 'u'; *o++ = '0'; *o++ = '0';
			*o++ = hx[c >> 4];
			*o++ = hx[c & 15];
		} else {
			*o++ = (char)c;
		}
	}
	*o++ = '"';
	*o = '\0';
	b->len = o - b->s;
}

void jb_cstr(struct jbuf *b, const char *s)
{
	if (!s)
		jb_raw(b, "null");
	else
		jb_str(b, s, strlen(s));
}

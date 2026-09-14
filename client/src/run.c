/* Program executor: connections, generic marshal/dispatch, raw wire, fds. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#include <wayland-client-core.h>
#include <xkbcommon/xkbcommon.h>
#include "target.h"
#include "wlfz.h"
#include "x11.h"

extern const struct wl_interface wlfz_wl_callback_interface;
extern const struct wl_interface wlfz_wl_registry_interface;

#define MAX_KEEP_FDS 256
/* data transfers: source send fds being written (sendsize), receive pipe
 * read ends being drained */
#define MAX_XFER_FDS 64
/* registry roundtrip of `connect cN sec`: a listener that isn't committed
 * yet never accepts, so don't wait the full roundtrip timeout for it */
#define SEC_CONNECT_MS 300
#define TAINTED_PROBE_MS 300
/* implicit syncs (disconnect / program end); raw garbage often desyncs the
 * stream for good, so tainted clients only get a short grace period */
#define IMPLICIT_SYNC_MS(c) ((c)->tainted ? 250 : ROUNDTRIP_TIMEOUT_MS)
/* state checkpoints (target_checkpoint): one before the first op, at
 * most STATE_CHECKPOINTS_MAX spread evenly over the program's sync points
 * (ctl and roundtrip ops that ran), and a final one; each may take
 * STATE_CHECKPOINT_MS, cut to the program's deadline, and is skipped
 * when less than STATE_CHECKPOINT_MIN_MS is left */
#define STATE_CHECKPOINTS_MAX 12
#define STATE_CHECKPOINT_MS 250
#define STATE_CHECKPOINT_MIN_MS 50

struct evrec {
	uint64_t seq, consumed; /* for $ev! */
	int nargs;
	uint32_t v[MAX_ARGS];
	char *s[MAX_ARGS];
	bool sv[MAX_ARGS];      /* s[] valid (string arg, possibly NULL) */
};

struct obj {
	char *name;
	int client;
	int gen;
	uint32_t id;
	const struct wlfz_iface_meta *meta;
	uint32_t version;
	struct wl_proxy *proxy;
	bool alive;
	bool is_display;
	bool server_created;
	struct evrec **evs;     /* meta->nev pointers, lazily */
};

struct global {
	uint32_t name;
	char *iface;
	uint32_t ver;
	bool removed;
};

struct client {
	bool connected, dead;
	const char *dead_reason;
	struct wl_display *d;
	int fd, gen;
	struct obj *display, *registry;
	struct global *globals;
	int nglobals, capglobals;
	uint32_t serial;
	bool have_serial;
	uint32_t next_raw_id;
	int live;
	bool tainted;
	bool err_logged;
	char errmsg[512];
	struct obj **srv;
	int nsrv, capsrv;
	bool salvaged;          /* peeked a wl_display.error (see peek_error) */
	uint32_t sv_id, sv_code;
	char sv_msg[512];
	int sendsize;           /* bytes written into each data source send fd */
};

/* a data transfer fd: a source's send fd we write `left` more bytes into,
 * or (left < 0) a receive pipe's read end we drain */
struct xfer {
	int fd;
	int left, off;
};

struct htent { char *key; struct obj *o; };

struct ctx {
	const struct program *p;
	const struct run_opts *o;
	struct client c[MAX_CLIENTS];
	int gen_counter;
	struct obj **objs;
	int nobjs, capobjs;
	struct htent *ht;
	size_t htcap, htn;
	int64_t start, deadline;
	bool timed_out, connect_failed, stop;
	int cur_op;
	uint64_t events;
	uint64_t evseq;
	uint64_t shm_total;
	int keep[MAX_KEEP_FDS];
	int nkeep;
	struct xfer xfer[MAX_XFER_FDS];
	int nxfer;
	uint64_t data_sent, data_received;
	/* the newest h:listen_sock's address, for connect cN sec */
	struct sockaddr_un sec_addr;
	socklen_t sec_addrlen;
	int ops_executed;
	unsigned tainted_mask;
	bool responsive;        /* deadline hit, but compositor answered */
	bool degraded_cur;
	struct jbuf skipped, degraded, perrs, cdead, ctlfail;
	int nskipped, ndegraded, nperrs, ncdead, nctlfail;
	int cp_stride, nsync;  /* checkpoint after every cp_stride-th sync point */
	/* session lock isolation: lock_obj got ext_session_lock_v1.locked
	 * and wasn't unlocked yet. A connection is armed once a sync on it
	 * started after that: input it gets later was sent while locked.
	 * lock_abandoned: lock_obj was destroyed without unlocking (another
	 * lock may replace it). lock_off: raw requests make it unknowable. */
	struct obj *lock_obj;
	bool lock_armed[MAX_CLIENTS];
	bool lock_abandoned, lock_off;
	struct jbuf lockleak;
	int nlockleak;
};

static struct client *log_client;
static bool g_trace;
static char *keymap_str;
static size_t keymap_len;       /* including NUL */
static bool keymap_tried;

int64_t now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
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

static char *xstrdup(const char *s)
{
	char *r = strdup(s ? s : "");
	if (!r) {
		fprintf(stderr, "wlfz-client: out of memory\n");
		exit(EXIT_INTERNAL);
	}
	return r;
}

static void trace(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void trace(const char *fmt, ...)
{
	if (!g_trace)
		return;
	va_list ap;
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
}

static int meta_cmp(const void *k, const void *e)
{
	return strcmp((const char *)k, ((const struct wlfz_iface_meta *)e)->name);
}

const struct wlfz_iface_meta *meta_lookup(const char *name)
{
	if (!name)
		return NULL;
	return bsearch(name, wlfz_ifaces, wlfz_n_ifaces, sizeof wlfz_ifaces[0], meta_cmp);
}

/* ---- libwayland log capture (protocol error messages) ---- */

static void log_handler(const char *fmt, va_list ap)
{
	char buf[1024];
	vsnprintf(buf, sizeof buf, fmt, ap);
	if (g_trace)
		fprintf(stderr, "  [libwayland] %s", buf);
	if (!log_client || !strstr(fmt, "error %d: "))
		return;
	const char *e = strstr(buf, ": error ");
	if (!e)
		return;
	e += 8;
	if (*e == '-')
		e++;
	while (*e >= '0' && *e <= '9')
		e++;
	if (e[0] == ':' && e[1] == ' ')
		e += 2;
	snprintf(log_client->errmsg, sizeof log_client->errmsg, "%s", e);
	size_t n = strlen(log_client->errmsg);
	if (n && log_client->errmsg[n - 1] == '\n')
		log_client->errmsg[n - 1] = '\0';
	log_client->err_logged = true;
}

/* ---- keymap ---- */

static void keymap_init(void)
{
	if (keymap_tried)
		return;
	keymap_tried = true;
	struct xkb_context *xc = xkb_context_new(XKB_CONTEXT_NO_ENVIRONMENT_NAMES);
	if (!xc)
		return;
	struct xkb_rule_names names = {"evdev", "pc105", "us", "", ""};
	struct xkb_keymap *km = xkb_keymap_new_from_names(xc, &names, XKB_KEYMAP_COMPILE_NO_FLAGS);
	if (km) {
		keymap_str = xkb_keymap_get_as_string(km, XKB_KEYMAP_FORMAT_TEXT_V1);
		if (keymap_str)
			keymap_len = strlen(keymap_str) + 1;
		trace("    keymap: %zu bytes (incl. NUL)\n", keymap_len);
		xkb_keymap_unref(km);
	}
	xkb_context_unref(xc);
}

/* ---- result helpers ---- */

static void add_skip(struct ctx *x, const char *reason)
{
	jb_fmt(&x->skipped, "%s[%d, ", x->nskipped++ ? ", " : "", x->cur_op);
	char tmp[96];
	snprintf(tmp, sizeof tmp, "skip:%s", reason);
	jb_cstr(&x->skipped, tmp);
	jb_raw(&x->skipped, "]");
	trace("    -> skip:%s\n", reason);
}

/* ---- names / objects ---- */

static uint64_t hstr(const char *s)
{
	uint64_t h = 1469598103934665603ull;
	while (*s)
		h = (h ^ (unsigned char)*s++) * 1099511628211ull;
	return h;
}

static struct htent *ht_find(struct ctx *x, const char *key)
{
	if (!x->htcap)
		return NULL;
	size_t i = hstr(key) & (x->htcap - 1);
	while (x->ht[i].key) {
		if (!strcmp(x->ht[i].key, key))
			return &x->ht[i];
		i = (i + 1) & (x->htcap - 1);
	}
	return NULL;
}

static void ht_put(struct ctx *x, const char *key, struct obj *o)
{
	struct htent *e = ht_find(x, key);
	if (e) {
		e->o = o;
		return;
	}
	if ((x->htn + 1) * 2 > x->htcap) {
		size_t nc = x->htcap ? x->htcap * 2 : 64;
		struct htent *nt = xcalloc(nc, sizeof *nt);
		for (size_t i = 0; i < x->htcap; i++) {
			if (!x->ht[i].key)
				continue;
			size_t j = hstr(x->ht[i].key) & (nc - 1);
			while (nt[j].key)
				j = (j + 1) & (nc - 1);
			nt[j] = x->ht[i];
		}
		free(x->ht);
		x->ht = nt;
		x->htcap = nc;
	}
	size_t i = hstr(key) & (x->htcap - 1);
	while (x->ht[i].key)
		i = (i + 1) & (x->htcap - 1);
	x->ht[i].key = xstrdup(key);
	x->ht[i].o = o;
	x->htn++;
}

static struct obj *lookup(struct ctx *x, const char *name)
{
	struct htent *e = name ? ht_find(x, name) : NULL;
	return e ? e->o : NULL;
}

static void name_obj(struct ctx *x, struct obj *o, const char *name, bool overwrite)
{
	if (!name)
		return;
	if (!overwrite && lookup(x, name))
		return;
	ht_put(x, name, o);
	free(o->name);
	o->name = xstrdup(name);
}

static struct obj *new_obj(struct ctx *x, int ci, const struct wlfz_iface_meta *m, uint32_t id,
			   uint32_t ver, struct wl_proxy *proxy)
{
	struct obj *o = xcalloc(1, sizeof *o);
	o->client = ci;
	o->gen = x->c[ci].gen;
	o->meta = m;
	o->id = id;
	o->version = ver;
	o->proxy = proxy;
	o->alive = true;
	if (x->nobjs == x->capobjs) {
		x->capobjs = x->capobjs ? x->capobjs * 2 : 64;
		struct obj **n = realloc(x->objs, x->capobjs * sizeof *n);
		if (!n) {
			fprintf(stderr, "wlfz-client: out of memory\n");
			exit(EXIT_INTERNAL);
		}
		x->objs = n;
	}
	x->objs[x->nobjs++] = o;
	x->c[ci].live++;
	return o;
}

static void obj_kill(struct ctx *x, struct obj *o)
{
	if (o->alive && x->c[o->client].gen == o->gen)
		x->c[o->client].live--;
	o->alive = false;
	o->proxy = NULL;
}

static void free_obj(struct obj *o)
{
	if (o->evs && o->meta) {
		for (int i = 0; i < o->meta->nev; i++) {
			if (!o->evs[i])
				continue;
			for (int j = 0; j < MAX_ARGS; j++)
				free(o->evs[i]->s[j]);
			free(o->evs[i]);
		}
	}
	free(o->evs);
	free(o->name);
	free(o);
}

static struct obj *find_by_id(struct ctx *x, int ci, uint32_t id)
{
	for (int i = x->nobjs - 1; i >= 0; i--) {
		struct obj *o = x->objs[i];
		if (o->client == ci && o->gen == x->c[ci].gen && o->id == id && o->alive)
			return o;
	}
	return NULL;
}

/* ---- event dispatch ---- */

static bool xfer_add(struct ctx *x, int fd, int left);
static void xfer_pump(struct ctx *x);

static int dispatcher(const void *data, void *target, uint32_t opcode,
		      const struct wl_message *msg, union wl_argument *args);

static void adopt_server_obj(struct ctx *x, int ci, struct wl_proxy *np,
			     const struct wl_interface *iface)
{
	struct client *c = &x->c[ci];
	const struct wlfz_iface_meta *m = iface ? meta_lookup(iface->name) : NULL;
	struct obj *no = new_obj(x, ci, m, wl_proxy_get_id(np), wl_proxy_get_version(np), np);
	no->server_created = true;
	if (wl_proxy_add_dispatcher(np, dispatcher, x, no) != 0)
		wl_proxy_set_user_data(np, no);
	int k = 0;
	for (int i = 0; i < c->nsrv; i++)
		if (c->srv[i]->meta == m)
			k++;
	if (c->nsrv == c->capsrv) {
		c->capsrv = c->capsrv ? c->capsrv * 2 : 16;
		struct obj **n = realloc(c->srv, c->capsrv * sizeof *n);
		if (!n)
			exit(EXIT_INTERNAL);
		c->srv = n;
	}
	c->srv[c->nsrv++] = no;
	if (m) {
		char nm[192];
		snprintf(nm, sizeof nm, "%s_%d", m->name, k);
		name_obj(x, no, nm, false);
		snprintf(nm, sizeof nm, "c%d_%s_%d", ci, m->name, k);
		name_obj(x, no, nm, false);
	}
}

static void registry_event(struct client *c, uint32_t opcode, union wl_argument *args)
{
	if (opcode == 0) {
		if (c->nglobals == c->capglobals) {
			c->capglobals = c->capglobals ? c->capglobals * 2 : 64;
			struct global *n = realloc(c->globals, c->capglobals * sizeof *n);
			if (!n)
				exit(EXIT_INTERNAL);
			c->globals = n;
		}
		struct global *g = &c->globals[c->nglobals++];
		g->name = args[0].u;
		g->iface = xstrdup(args[1].s);
		g->ver = args[2].u;
		g->removed = false;
	} else if (opcode == 1) {
		for (int i = 0; i < c->nglobals; i++)
			if (c->globals[i].name == args[0].u)
				c->globals[i].removed = true;
	}
}

static void trace_event(struct obj *o, const struct wl_message *msg, union wl_argument *args)
{
	if (!g_trace)
		return;
	fprintf(stderr, "  [ev c%d] %s#%u.%s(", o ? o->client : -1,
		o && o->meta ? o->meta->name : "?", o ? o->id : 0, msg->name);
	int si = 0;
	for (const char *s = msg->signature; *s; s++) {
		if ((*s >= '0' && *s <= '9') || *s == '?')
			continue;
		if (si)
			fprintf(stderr, ", ");
		union wl_argument *a = &args[si];
		switch (*s) {
		case 'i': fprintf(stderr, "%d", a->i); break;
		case 'u': fprintf(stderr, "%u", a->u); break;
		case 'f': fprintf(stderr, "%f", wl_fixed_to_double(a->f)); break;
		case 's': fprintf(stderr, "\"%.60s\"", a->s ? a->s : "(null)"); break;
		case 'o': fprintf(stderr, "#%u", a->o ? wl_proxy_get_id((struct wl_proxy *)a->o) : 0); break;
		case 'n': fprintf(stderr, "new#%u", a->o ? wl_proxy_get_id((struct wl_proxy *)a->o) : 0); break;
		case 'a': fprintf(stderr, "array[%zu]", a->a ? a->a->size : 0); break;
		case 'h': fprintf(stderr, "fd%d", a->h); break;
		}
		si++;
	}
	fprintf(stderr, ")\n");
}

/* input a client must not get while another client's session lock is
 * in effect, and the index of its state arg: only a press counts (a
 * release ends a press made before the lock) */
static const struct {
	const char *name;
	int state_arg;
} lock_input[] = {
	{"wl_keyboard.enter", -1}, {"wl_keyboard.key", 3},
	{"wl_pointer.enter", -1}, {"wl_pointer.motion", -1},
	{"wl_pointer.button", 3}, {"wl_pointer.axis", -1},
	{"zwp_relative_pointer_v1.relative_motion", -1},
	{"zwp_pointer_gesture_swipe_v1.begin", -1},
	{"zwp_pointer_gesture_pinch_v1.begin", -1},
	{"zwp_pointer_gesture_hold_v1.begin", -1}, {"wl_touch.down", -1},
	{"zwp_tablet_tool_v2.proximity_in", -1}, {"zwp_tablet_tool_v2.down", -1},
	{"zwp_tablet_tool_v2.button", 2}, {"zwp_text_input_v3.enter", -1},
	{"wl_data_device.enter", -1}, {NULL, 0},
};

/* ci's current connection holds the session lock */
static bool lock_holder(struct ctx *x, int ci)
{
	return x->lock_obj && x->lock_obj->client == ci && x->c[ci].gen == x->lock_obj->gen;
}

static void lock_event(struct ctx *x, struct obj *o, const struct wl_message *msg,
		       const union wl_argument *args)
{
	if (!o || !o->meta || x->lock_off)
		return;
	const char *iface = o->meta->name;
	if (!strcmp(iface, "ext_session_lock_v1")) {
		if (!strcmp(msg->name, "locked")) {
			x->lock_obj = o;
			x->lock_abandoned = false;
			memset(x->lock_armed, 0, sizeof x->lock_armed);
		} else if (!strcmp(msg->name, "finished") && x->lock_obj == o) {
			x->lock_obj = NULL;
		}
		return;
	}
	if (!x->lock_obj || lock_holder(x, o->client) || o->gen != x->c[o->client].gen ||
	    !x->lock_armed[o->client])
		return;
	char name[128];
	snprintf(name, sizeof name, "%s.%s", iface, msg->name);
	for (int i = 0; lock_input[i].name; i++) {
		if (strcmp(name, lock_input[i].name))
			continue;
		int sa = lock_input[i].state_arg;
		if (sa >= 0 && args[sa].u == 0)  /* released */
			return;
		/* one entry per event name */
		if (x->lockleak.s && strstr(x->lockleak.s, name))
			return;
		if (x->nlockleak++)
			jb_raw(&x->lockleak, ", ");
		jb_str(&x->lockleak, name, strlen(name));
		return;
	}
}

static int dispatcher(const void *data, void *target, uint32_t opcode,
		      const struct wl_message *msg, union wl_argument *args)
{
	struct ctx *x = (struct ctx *)data;
	struct wl_proxy *p = target;
	struct obj *o = wl_proxy_get_user_data(p);
	x->events++;
	trace_event(o, msg, args);
	lock_event(x, o, msg, args);
	int ci = o ? o->client : -1;
	struct client *c = ci >= 0 ? &x->c[ci] : NULL;

	const struct wlfz_msg_meta *mm = NULL;
	if (o && o->meta && opcode < (uint32_t)o->meta->nev)
		mm = &o->meta->evs[opcode];

	if (o && mm && o->meta->nev > 0) {
		if (!o->evs)
			o->evs = xcalloc(o->meta->nev, sizeof *o->evs);
		struct evrec *r = o->evs[opcode];
		if (!r)
			r = o->evs[opcode] = xcalloc(1, sizeof *r);
		for (int j = 0; j < MAX_ARGS; j++) {
			free(r->s[j]);
			r->s[j] = NULL;
			r->sv[j] = false;
		}
		r->nargs = mm->nargs;
		r->seq = ++x->evseq;
		int si = 0;
		for (int j = 0; j < mm->nargs && j < MAX_ARGS; j++) {
			const struct wlfz_arg_meta *am = &mm->args[j];
			if (am->type == 'n' && !am->iface)
				si += 2;
			if (si >= MAX_ARGS)
				break;
			union wl_argument *a = &args[si];
			switch (am->type) {
			case 'i': case 'u': case 'f': case 'h':
				r->v[j] = a->u;
				break;
			case 's':
				r->s[j] = a->s ? xstrdup(a->s) : NULL;
				r->sv[j] = true;
				break;
			case 'o': case 'n':
				r->v[j] = a->o ? wl_proxy_get_id((struct wl_proxy *)a->o) : 0;
				break;
			case 'a':
				r->v[j] = a->a ? (uint32_t)a->a->size : 0;
				break;
			}
			if (c && (am->type == 'u' || am->type == 'i') && !strcmp(am->name, "serial")) {
				c->serial = a->u;
				c->have_serial = true;
			}
			si++;
		}
	}
	if (c && o == c->registry)
		registry_event(c, opcode, args);

	/* a data source's send(mime_type, fd): with `sendsize cN BYTES` the
	 * client writes BYTES into the fd (from xfer_pump, non-blocking) and
	 * then closes it, as a real clipboard source does; else just closes */
	int keep_h = -1;
	if (c && c->sendsize > 0 && o && o->meta && mm && !strcmp(mm->name, "send") &&
	    (!strcmp(o->meta->name, "wl_data_source") ||
	     !strcmp(o->meta->name, "zwp_primary_selection_source_v1") ||
	     !strcmp(o->meta->name, "zwlr_data_control_source_v1") ||
	     !strcmp(o->meta->name, "ext_data_control_source_v1")) &&
	    msg->signature[strcspn(msg->signature, "h")] == 'h') {
		int hi = 0;
		for (const char *s = msg->signature; *s && *s != 'h'; s++)
			if (!((*s >= '0' && *s <= '9') || *s == '?'))
				hi++;
		if (hi < MAX_ARGS && args[hi].h >= 0 && xfer_add(x, args[hi].h, c->sendsize))
			keep_h = hi;
	}

	/* fds are ours to close; new_id proxies get our dispatcher */
	int si = 0;
	for (const char *s = msg->signature; *s; s++) {
		if ((*s >= '0' && *s <= '9') || *s == '?')
			continue;
		if (si >= MAX_ARGS)
			break;
		if (*s == 'h' && args[si].h >= 0 && si != keep_h)
			close(args[si].h);
		else if (*s == 'n' && args[si].o && ci >= 0)
			adopt_server_obj(x, ci, (struct wl_proxy *)args[si].o, msg->types[si]);
		si++;
	}

	if (o && mm && mm->destructor && !o->is_display && o->proxy == p) {
		wl_proxy_destroy(p);
		obj_kill(x, o);
	}
	return 0;
}

/* ---- connection pumping ---- */

static size_t pad4(size_t n) { return (n + 3) & ~(size_t)3; }

/* libwayland-client 1.23 keeps reading after the server's wl_display.error
 * and, when the server hung up with our requests still unread, gets
 * ECONNRESET and marks the display dead before the error event is
 * dispatched: the message is lost. So we peek at the socket before
 * libwayland reads it and remember any wl_display(1).error that ends the
 * stream (the server never sends anything after it). */
static bool scan_error(const uint8_t *b, size_t len, uint32_t *oid, uint32_t *code,
		       char *msg, size_t msglen)
{
	size_t lo = len > 4116 + 20 ? len - 4116 - 20 : 0;
	for (size_t off = lo & ~(size_t)3; off + 20 <= len; off += 4) {
		uint32_t h[5];
		memcpy(h, b + off, sizeof h);
		uint32_t size = h[1] >> 16, sl = h[4];
		if (h[0] != 1 || (h[1] & 0xffff) != 0 || sl == 0 || sl > 4096 ||
		    size != 20 + pad4(sl) || off + size != len || b[off + 20 + sl - 1] != '\0')
			continue;
		*oid = h[2];
		*code = h[3];
		snprintf(msg, msglen, "%s", (const char *)b + off + 20);
		return true;
	}
	return false;
}

static uint8_t peekbuf[512 * 1024];

static void peek_error(struct ctx *x, int ci)
{
	struct client *c = &x->c[ci];
	int avail = 0;
	if (ioctl(c->fd, FIONREAD, &avail) < 0 || avail < 20)
		return;
	ssize_t n = recv(c->fd, peekbuf, sizeof peekbuf, MSG_PEEK | MSG_DONTWAIT);
	if (n < 20 || (size_t)n == sizeof peekbuf)
		return;
	if (scan_error(peekbuf, (size_t)n, &c->sv_id, &c->sv_code, c->sv_msg, sizeof c->sv_msg))
		c->salvaged = true;
}

static void client_check(struct ctx *x, int ci)
{
	struct client *c = &x->c[ci];
	if (!c->connected || c->dead)
		return;
	int err = wl_display_get_error(c->d);
	if (!err)
		return;
	c->dead = true;
	const struct wl_interface *iface = NULL;
	uint32_t id = 0;
	uint32_t code = wl_display_get_protocol_error(c->d, &iface, &id);
	const char *iname = iface ? iface->name : NULL;
	bool salvaged = false;
	if (!c->err_logged && !iface && !id && c->salvaged) {
		id = c->sv_id;
		code = c->sv_code;
		memcpy(c->errmsg, c->sv_msg, sizeof c->errmsg);
		struct obj *eo = id == 1 ? c->display : find_by_id(x, ci, id);
		iname = eo && eo->meta ? eo->meta->name : NULL;
		salvaged = true;
	}
	if (c->err_logged || iface || id || salvaged) {
		c->dead_reason = "conn_dead";
		struct jbuf *b = &x->perrs;
		jb_fmt(b, "%s{\"client\": \"c%d\", \"op_index\": %d, \"interface\": ",
		       x->nperrs++ ? ", " : "", ci, x->cur_op);
		jb_cstr(b, iname);
		jb_fmt(b, ", \"object_id\": %u, \"code\": %u, \"message\": ", id, code);
		jb_cstr(b, c->errmsg);
		jb_raw(b, "}");
		trace("    !! c%d protocol error %s#%u code %u: %s%s\n", ci,
		      iname ? iname : "?", id, code, c->errmsg, salvaged ? " (salvaged)" : "");
	} else {
		c->dead_reason = "client_dead";
		struct jbuf *b = &x->cdead;
		jb_fmt(b, "%s{\"client\": \"c%d\", \"op_index\": %d, \"error\": ",
		       x->ncdead++ ? ", " : "", ci, x->cur_op);
		jb_cstr(b, strerror(err));
		jb_raw(b, "}");
		trace("    !! c%d libwayland failure: %s\n", ci, strerror(err));
	}
}

static bool past_deadline(struct ctx *x)
{
	if (now_ms() >= x->deadline) {
		x->timed_out = true;
		return true;
	}
	return false;
}

/* read & dispatch whatever arrives within timeout_ms (0 = non-blocking).
 * returns 1 if read, 0 nothing, -1 error */
static int read_events(struct ctx *x, int ci, int timeout_ms)
{
	struct client *c = &x->c[ci];
	xfer_pump(x);
	log_client = c;
	if (wl_display_dispatch_pending(c->d) < 0)
		return -1;
	int guard = 0;
	while (wl_display_prepare_read(c->d) != 0) {
		if (wl_display_dispatch_pending(c->d) < 0)
			return -1;
		if (++guard > 1000)
			return 0;
	}
	struct pollfd pf = {.fd = c->fd, .events = POLLIN};
	int r = poll(&pf, 1, timeout_ms);
	if (r <= 0) {
		wl_display_cancel_read(c->d);
		return 0;
	}
	peek_error(x, ci);
	if (wl_display_read_events(c->d) < 0) {
		trace("    read_events: %s (revents %#x)\n", strerror(errno), pf.revents);
		return -1;
	}
	if (wl_display_dispatch_pending(c->d) < 0) {
		trace("    dispatch_pending: %s\n", strerror(errno));
		return -1;
	}
	xfer_pump(x);   /* send fds that just arrived get their first bytes */
	return 1;
}

/* If the server already hung up on us, read everything it sent before
 * writing again: a write to a reset socket fails with ECONNRESET, libwayland
 * marks the display dead and the queued wl_display.error (the interesting
 * part) would never be dispatched. Returns true if the peer is gone. */
static bool drain_if_hungup(struct ctx *x, int ci)
{
	struct client *c = &x->c[ci];
	struct pollfd pf = {.fd = c->fd, .events = POLLRDHUP};
	if (poll(&pf, 1, 0) <= 0 || !(pf.revents & (POLLHUP | POLLRDHUP | POLLERR)))
		return false;
	for (int i = 0; i < 64 && read_events(x, ci, 0) > 0; i++)
		;
	return true;
}

/* 0 ok, -1 error, -2 deadline */
static int flush_client(struct ctx *x, int ci, int64_t end)
{
	struct client *c = &x->c[ci];
	if (drain_if_hungup(x, ci) && wl_display_get_error(c->d))
		return -1;
	for (;;) {
		log_client = c;
		if (wl_display_flush(c->d) >= 0)
			return 0;
		trace("    flush: %s\n", strerror(errno));
		if (errno != EAGAIN)
			return wl_display_get_error(c->d) ? -1 : 0;
		if (now_ms() >= end)
			return -2;
		struct pollfd pf = {.fd = c->fd, .events = POLLOUT};
		poll(&pf, 1, 20);
		/* keep the server unblocked while we wait */
		if (read_events(x, ci, 0) < 0)
			return -1;
	}
}

static int sync_dispatcher(const void *data, void *target, uint32_t opcode,
			   const struct wl_message *msg, union wl_argument *args)
{
	(void)target; (void)opcode; (void)msg; (void)args;
	*(int *)data = 1;
	return 0;
}

/* 0 done, 1 roundtrip timeout, -1 client died, -2 program deadline */
static int do_sync(struct ctx *x, int ci, int timeout_ms)
{
	struct client *c = &x->c[ci];
	if (wl_display_get_error(c->d))
		return -1;
	int done = 0;
	log_client = c;
	struct obj *lock = x->lock_obj;
	struct wl_proxy *cb = wl_proxy_marshal_flags((struct wl_proxy *)c->d, 0,
						     &wlfz_wl_callback_interface, 1, 0, NULL);
	if (!cb)
		return -1;
	wl_proxy_add_dispatcher(cb, sync_dispatcher, &done, NULL);
	int64_t end = now_ms() + timeout_ms;
	bool prog = false;
	if (end >= x->deadline) {
		end = x->deadline;
		prog = true;
	}
	int rc;
	for (;;) {
		int f = flush_client(x, ci, end);
		if (f == -1) {
			rc = -1;
			break;
		}
		if (done) {
			rc = 0;
			break;
		}
		int64_t rem = end - now_ms();
		if (f == -2 || rem <= 0) {
			rc = prog ? -2 : 1;
			break;
		}
		if (read_events(x, ci, rem > 100 ? 100 : (int)rem) < 0) {
			rc = -1;
			break;
		}
		if (done) {
			rc = 0;
			break;
		}
	}
	wl_proxy_destroy(cb);
	if (rc == -2)
		x->timed_out = true;
	if (rc == 0 && lock && x->lock_obj == lock)
		x->lock_armed[ci] = true;
	return rc;
}

#define LOCK_DRAIN_MS 250

/* While locked, sync the other connections: those not armed yet (all:
 * every one, to read input sent so far). Returns -2 at the deadline. */
static int lock_drain(struct ctx *x, bool all)
{
	for (int pass = 0; pass < 2 && x->lock_obj; pass++) {
		struct obj *lk = x->lock_obj;
		for (int ci = 0; ci < MAX_CLIENTS && x->lock_obj == lk; ci++) {
			if (lock_holder(x, ci) || !x->c[ci].connected || x->c[ci].dead ||
			    (!all && x->lock_armed[ci]))
				continue;
			int r = do_sync(x, ci, LOCK_DRAIN_MS);
			client_check(x, ci);
			if (r == -2)
				return -2;
		}
		if (x->lock_obj == lk)  /* else a new lock disarmed them all */
			break;
	}
	return 0;
}

static void teardown_client(struct ctx *x, int ci)
{
	struct client *c = &x->c[ci];
	if (!c->connected)
		return;
	x->lock_armed[ci] = false;
	if (lock_holder(x, ci))
		x->lock_abandoned = true;
	for (int i = 0; i < x->nobjs; i++) {
		struct obj *o = x->objs[i];
		if (o->client != ci || o->gen != c->gen)
			continue;
		if (o->proxy && !o->is_display)
			wl_proxy_destroy(o->proxy);
		o->proxy = NULL;
		o->alive = false;
	}
	wl_display_disconnect(c->d);
	for (int i = 0; i < c->nglobals; i++)
		free(c->globals[i].iface);
	free(c->globals);
	free(c->srv);
	int gen = c->gen;
	memset(c, 0, sizeof *c);
	c->gen = gen;
	c->fd = -1;
}

/* ---- fds ---- */

static void keep_fd(struct ctx *x, int fd)
{
	if (x->nkeep < MAX_KEEP_FDS)
		x->keep[x->nkeep++] = fd;
	else
		close(fd);
}

static const char xfer_text[] = "wlfz clipboard text 0123456789 \xc3\xa9\xe2\x82\xac\n";

/* left > 0: write that many bytes into fd, then close it; left < 0:
 * read and drop what arrives until EOF. False if the table is full. */
static bool xfer_add(struct ctx *x, int fd, int left)
{
	if (x->nxfer >= MAX_XFER_FDS)
		return false;
	int fl = fcntl(fd, F_GETFL);
	if (fl >= 0)
		fcntl(fd, F_SETFL, fl | O_NONBLOCK);
	x->xfer[x->nxfer++] = (struct xfer){.fd = fd, .left = left};
	return true;
}

/* move data on every transfer fd without blocking: called before each
 * Wayland read, i.e. only while the program syncs or dispatches */
static void xfer_pump(struct ctx *x)
{
	static char buf[65536];
	for (int i = 0; i < x->nxfer; i++) {
		struct xfer *f = &x->xfer[i];
		bool done = false;
		for (int round = 0; round < 16 && !done; round++) {
			ssize_t n;
			if (f->left > 0) {
				size_t want = f->left < (int)sizeof buf ? (size_t)f->left : sizeof buf;
				size_t tl = sizeof xfer_text - 1;
				for (size_t k = 0; k < want; k++)
					buf[k] = xfer_text[(f->off + k) % tl];
				n = write(f->fd, buf, want);
				if (n > 0) {
					f->left -= (int)n;
					f->off += (int)n;
					x->data_sent += (uint64_t)n;
				}
				done = f->left == 0 || (n < 0 && errno != EINTR && errno != EAGAIN &&
							errno != EWOULDBLOCK);
				if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
					break;
			} else {
				n = read(f->fd, buf, sizeof buf);
				if (n > 0)
					x->data_received += (uint64_t)n;
				done = n == 0 || (n < 0 && errno != EINTR && errno != EAGAIN &&
						  errno != EWOULDBLOCK);
				if (n < 0)
					break;
			}
		}
		if (done) {
			close(f->fd);
			x->xfer[i--] = x->xfer[--x->nxfer];
		}
	}
}

static void xfer_close_all(struct ctx *x)
{
	for (int i = 0; i < x->nxfer; i++)
		close(x->xfer[i].fd);
	x->nxfer = 0;
}

static int make_fd(struct ctx *x, const struct arg *t, const char **why)
{
	int fd = -1, p[2];
	*why = "fd_error";
	switch (t->fdk) {
	case FD_SHM:
	case FD_SHM_RO: {
		if (x->shm_total + t->fd_size > MAX_SHM_TOTAL) {
			*why = "shm_limit";
			return -1;
		}
		bool ro = t->fdk == FD_SHM_RO;
		fd = memfd_create("wlfz-shm", MFD_CLOEXEC | (ro ? MFD_ALLOW_SEALING : 0));
		if (fd < 0)
			return -1;
		if (ftruncate(fd, t->fd_size) < 0) {
			close(fd);
			return -1;
		}
		if (t->fd_byte && t->fd_size) {
			void *m = mmap(NULL, t->fd_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
			if (m != MAP_FAILED) {
				memset(m, t->fd_byte, t->fd_size);
				munmap(m, t->fd_size);
			}
		}
		x->shm_total += t->fd_size;
		if (ro) {
			fcntl(fd, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL);
			char path[64];
			snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
			int rfd = open(path, O_RDONLY | O_CLOEXEC);
			close(fd);
			fd = rfd;
		}
		return fd;
	}
	case FD_KEYMAP:
		keymap_init();
		if (!keymap_str) {
			*why = "no_keymap";
			return -1;
		}
		fd = memfd_create("wlfz-keymap", MFD_CLOEXEC);
		if (fd < 0)
			return -1;
		if (write(fd, keymap_str, keymap_len) != (ssize_t)keymap_len) {
			close(fd);
			return -1;
		}
		return fd;
	case FD_DEVNULL:
		return open("/dev/null", O_RDWR | O_CLOEXEC);
	case FD_PIPE_R:
	case FD_PIPE_W:
		if (pipe2(p, O_CLOEXEC | O_NONBLOCK) < 0)
			return -1;
		if (t->fdk == FD_PIPE_R) {
			keep_fd(x, p[1]);
			return p[0];
		}
		/* the write end goes to a data offer's receive (or the like):
		 * read what arrives, as the receiving client would */
		if (!xfer_add(x, p[0], -1))
			keep_fd(x, p[0]);
		return p[1];
	case FD_LISTEN_SOCK: {
		fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
		if (fd < 0)
			return -1;
		struct sockaddr_un sa = {.sun_family = AF_UNIX};
		/* autobind to a unique abstract address */
		if (bind(fd, (struct sockaddr *)&sa, sizeof(sa_family_t)) < 0 || listen(fd, 4) < 0) {
			close(fd);
			return -1;
		}
		/* remember the address: connect cN sec connects to it */
		x->sec_addrlen = sizeof x->sec_addr;
		if (getsockname(fd, (struct sockaddr *)&x->sec_addr, &x->sec_addrlen) < 0)
			x->sec_addrlen = 0;
		return fd;
	}
	case FD_CLOSED:
		*why = "closed_fd";
		return -1;
	}
	return -1;
}

/* ---- value resolution ---- */

static const struct wlfz_msg_meta *find_msg(const struct wlfz_iface_meta *m, bool ev,
					    const char *name, int *opcode)
{
	if (!m)
		return NULL;
	int n = ev ? m->nev : m->nreq;
	const struct wlfz_msg_meta *v = ev ? m->evs : m->reqs;
	for (int i = 0; i < n; i++)
		if (!strcmp(v[i].name, name)) {
			if (opcode)
				*opcode = i;
			return &v[i];
		}
	return NULL;
}

/* find the stored event value; returns arg meta or NULL */
static const struct wlfz_arg_meta *ev_value(struct ctx *x, const struct arg *t, struct evrec **rec)
{
	struct obj *o = lookup(x, t->str);
	int opc;
	const struct wlfz_msg_meta *mm = o ? find_msg(o->meta, true, t->ev_event, &opc) : NULL;
	if (!mm || !o->evs || !o->evs[opc] || t->ev_idx >= mm->nargs)
		return NULL;
	*rec = o->evs[opc];
	(void)x;
	return &mm->args[t->ev_idx];
}

/* $ev! (once): true if some once-arg has no fresh (unconsumed) event */
static bool ev_stale(struct ctx *x, const struct op *op)
{
	for (int j = 0; j < op->nargs; j++) {
		const struct arg *t = &op->args[j];
		if (t->src != V_EV || !t->once)
			continue;
		struct evrec *r;
		if (!ev_value(x, t, &r) || r->seq == r->consumed)
			return true;
	}
	return false;
}

static void ev_consume(struct ctx *x, const struct op *op)
{
	for (int j = 0; j < op->nargs; j++) {
		const struct arg *t = &op->args[j];
		struct evrec *r;
		if (t->src == V_EV && t->once && ev_value(x, t, &r))
			r->consumed = r->seq;
	}
}

static uint32_t resolve_num(struct ctx *x, int ci, const struct arg *t)
{
	struct client *c = &x->c[ci];
	switch (t->src) {
	case V_SERIAL:
		if (c->have_serial)
			return c->serial;
		x->degraded_cur = true;
		return 0;
	case V_KEYMAP_SIZE:
		keymap_init();
		if (!keymap_str)
			x->degraded_cur = true;
		return (uint32_t)keymap_len;
	case V_EV: {
		struct evrec *r;
		const struct wlfz_arg_meta *am = ev_value(x, t, &r);
		if (!am || am->type == 's' || am->type == 'a') {
			if (am && am->type == 'a')
				return r->v[t->ev_idx];
			x->degraded_cur = true;
			return 0;
		}
		uint32_t v = r->v[t->ev_idx];
		if (t->kind == A_FIXED && am->type != 'f')
			return (uint32_t)wl_fixed_from_int((int32_t)v);
		if (t->kind != A_FIXED && am->type == 'f')
			return (uint32_t)wl_fixed_to_int((wl_fixed_t)v);
		return v;
	}
	default:
		return t->num;
	}
}

/* string value; *isnull set when result is null */
static const char *resolve_str(struct ctx *x, const struct arg *t, size_t *len, bool *isnull)
{
	*isnull = false;
	if (t->src == V_NULL) {
		*isnull = true;
		*len = 0;
		return NULL;
	}
	if (t->src == V_EV) {
		struct evrec *r;
		const struct wlfz_arg_meta *am = ev_value(x, t, &r);
		if (!am || am->type != 's' || !r->sv[t->ev_idx]) {
			x->degraded_cur = true;
			*isnull = true;
			*len = 0;
			return NULL;
		}
		const char *s = r->s[t->ev_idx];
		if (!s)
			*isnull = true;
		*len = s ? strlen(s) : 0;
		return s;
	}
	*len = t->len;
	return t->str;
}

/* object reference -> obj (NULL if null/unresolved; *degraded if unresolved) */
static struct obj *resolve_obj(struct ctx *x, int ci, const struct arg *t, bool *isnull)
{
	*isnull = false;
	switch (t->src) {
	case V_NULL:
		*isnull = true;
		return NULL;
	case V_NEWOBJ: {
		struct client *c = &x->c[ci];
		const struct wlfz_iface_meta *m = meta_lookup(t->str);
		int k = 0;
		for (int i = 0; m && i < c->nsrv; i++)
			if (c->srv[i]->meta == m && k++ == t->ev_idx)
				return c->srv[i];
		x->degraded_cur = true;
		return NULL;
	}
	case V_EV: {
		struct evrec *r;
		const struct wlfz_arg_meta *am = ev_value(x, t, &r);
		struct obj *src = lookup(x, t->str);
		struct obj *o = NULL;
		if (am && src && (am->type == 'o' || am->type == 'n') && r->v[t->ev_idx])
			o = find_by_id(x, src->client, r->v[t->ev_idx]);
		if (!o)
			x->degraded_cur = true;
		return o;
	}
	default:
		return lookup(x, t->str);
	}
}

/* ---- ops ---- */

static const char *client_state(struct ctx *x, int ci)
{
	struct client *c = &x->c[ci];
	if (!c->connected)
		return "no_client";
	if (c->dead)
		return c->dead_reason;
	return NULL;
}

static const char *obj_state(struct ctx *x, struct obj *o)
{
	struct client *c = &x->c[o->client];
	if (!c->connected || c->gen != o->gen)
		return "conn_dead";
	if (c->dead)
		return c->dead_reason;
	return NULL;
}

/* returns 0 executed, 1 skipped (already recorded), 2 stop program */
static int op_connect(struct ctx *x, const struct op *op)
{
	int ci = op->client;
	struct client *c = &x->c[ci];
	if (c->connected) {
		add_skip(x, "already_connected");
		return 1;
	}
	struct wl_display *d;
	if (op->sec) {
		/* a sandboxed client: connect to the listening socket the program
		 * handed to wp_security_context_v1.create_listener. A listener
		 * the compositor closed refuses; that's a skip, not a failure. */
		if (!x->sec_addrlen) {
			add_skip(x, "sec_no_listener");
			return 1;
		}
		int sfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
		if (sfd < 0 || connect(sfd, (struct sockaddr *)&x->sec_addr, x->sec_addrlen) < 0) {
			if (sfd >= 0)
				close(sfd);
			add_skip(x, "sec_refused");
			return 1;
		}
		d = wl_display_connect_to_fd(sfd);
		if (!d) {
			close(sfd);
			add_skip(x, "sec_refused");
			return 1;
		}
	} else {
		d = wl_display_connect(NULL);
	}
	if (!d) {
		x->connect_failed = true;
		trace("    !! connect failed: %s\n", strerror(errno));
		return 2;
	}
	int gen = ++x->gen_counter;
	memset(c, 0, sizeof *c);
	c->connected = true;
	c->d = d;
	c->fd = wl_display_get_fd(d);
	c->gen = gen;
	c->next_raw_id = RAW_ID_BASE;
	char nm[32];
	c->display = new_obj(x, ci, meta_lookup("wl_display"), 1, 1, (struct wl_proxy *)d);
	c->display->is_display = true;
	c->live--;      /* the display does not count against the object limit */
	snprintf(nm, sizeof nm, "c%d_display", ci);
	name_obj(x, c->display, nm, true);
	log_client = c;
	struct wl_proxy *reg = wl_proxy_marshal_flags((struct wl_proxy *)d, 1,
						      &wlfz_wl_registry_interface, 1, 0, NULL);
	if (!reg) {
		client_check(x, ci);
		return 0;
	}
	c->registry = new_obj(x, ci, meta_lookup("wl_registry"), wl_proxy_get_id(reg), 1, reg);
	wl_proxy_add_dispatcher(reg, dispatcher, x, c->registry);
	snprintf(nm, sizeof nm, "c%d_registry", ci);
	name_obj(x, c->registry, nm, true);
	int r = do_sync(x, ci, op->sec ? SEC_CONNECT_MS : ROUNDTRIP_TIMEOUT_MS);
	if (r == -2)
		return 2;
	if (r == 1)
		trace("    connect: registry roundtrip timed out\n");
	client_check(x, ci);
	return 0;
}

static int op_disconnect(struct ctx *x, const struct op *op)
{
	int ci = op->client;
	struct client *c = &x->c[ci];
	if (!c->connected) {
		add_skip(x, "no_client");
		return 1;
	}
	if (!c->dead) {
		/* make sure everything sent so far is processed (the server drops
		 * unread requests on HANGUP) */
		int r = do_sync(x, ci, IMPLICIT_SYNC_MS(&x->c[ci]));
		client_check(x, ci);
		if (r == -2) {
			teardown_client(x, ci);
			return 2;
		}
	}
	teardown_client(x, ci);
	return 0;
}

static int op_bind(struct ctx *x, const struct op *op)
{
	int ci = op->client;
	struct client *c = &x->c[ci];
	const char *st = client_state(x, ci);
	if (st) {
		add_skip(x, st);
		return 1;
	}
	const struct wlfz_iface_meta *m = meta_lookup(op->iface);
	if (!m) {
		add_skip(x, "unknown_iface");
		return 1;
	}
	if (!c->registry || !c->registry->proxy) {
		add_skip(x, "dead");
		return 1;
	}
	struct global *g = NULL;
	int k = 0;
	for (int i = 0; i < c->nglobals; i++) {
		if (c->globals[i].removed || strcmp(c->globals[i].iface, op->iface))
			continue;
		if (k++ == op->k) {
			g = &c->globals[i];
			break;
		}
	}
	if (!g) {
		add_skip(x, "no_global");
		return 1;
	}
	if (c->live >= MAX_LIVE_OBJS) {
		add_skip(x, "obj_limit");
		return 1;
	}
	uint32_t ver = op->ver;
	if (!op->bang) {
		if (ver > g->ver)
			ver = g->ver;
		if (ver < 1)
			ver = 1;
	}
	union wl_argument a[4];
	a[0].u = g->name;
	a[1].s = m->iface->name;
	a[2].u = ver;
	a[3].o = NULL;
	log_client = c;
	struct wl_proxy *np = wl_proxy_marshal_array_flags(c->registry->proxy, 0, m->iface, ver, 0, a);
	if (!np) {
		client_check(x, ci);
		return 0;
	}
	struct obj *no = new_obj(x, ci, m, wl_proxy_get_id(np), ver, np);
	wl_proxy_add_dispatcher(np, dispatcher, x, no);
	name_obj(x, no, op->name, true);
	trace("    bound %s v%u as %s#%u\n", m->name, ver, op->name, no->id);
	return 0;
}

static int op_req(struct ctx *x, const struct op *op)
{
	struct obj *o = lookup(x, op->name);
	if (!o) {
		add_skip(x, "unknown_name");
		return 1;
	}
	const char *st = obj_state(x, o);
	if (st) {
		add_skip(x, st);
		return 1;
	}
	if (!o->alive) {
		add_skip(x, "dead");
		return 1;
	}
	if (!o->proxy) {
		add_skip(x, "no_proxy");
		return 1;
	}
	if (!o->meta) {
		add_skip(x, "unknown_iface");
		return 1;
	}
	int ci = o->client;
	struct client *c = &x->c[ci];
	int opcode;
	const struct wlfz_msg_meta *mm = find_msg(o->meta, false, op->reqname, &opcode);
	if (!mm) {
		add_skip(x, "no_request");
		return 1;
	}
	if (opcode >= (int)o->meta->iface->method_count) {
		add_skip(x, "no_request");
		return 1;
	}
	if ((uint32_t)mm->since > o->version) {
		add_skip(x, "since");
		return 1;
	}
	if (mm->nargs != op->nargs) {
		add_skip(x, "argc");
		return 1;
	}
	if (ev_stale(x, op)) {
		add_skip(x, "stale");
		return 1;
	}
	/* session lock: read what the others got while locked before an
	 * unlock. Tracking stops on any unlock, and when a new lock may
	 * replace an abandoned one (until its locked event). */
	bool is_lock = !strcmp(o->meta->name, "ext_session_lock_v1");
	if (x->lock_obj && is_lock && !strcmp(op->reqname, "unlock_and_destroy") &&
	    lock_drain(x, true) == -2) {
		x->timed_out = true;
		return 2;
	}
	if (is_lock && client_state(x, ci)) {   /* died in the drain */
		add_skip(x, client_state(x, ci));
		return 1;
	}
	/* a new lock: learn whether the holder's connection is gone (then
	 * the new lock replaces the abandoned one) */
	bool is_new_lock = x->lock_obj && !strcmp(op->reqname, "lock") &&
			   !strcmp(o->meta->name, "ext_session_lock_manager_v1");
	if (is_new_lock && lock_holder(x, x->lock_obj->client) &&
	    x->lock_obj->client != ci && x->c[x->lock_obj->client].connected &&
	    !x->c[x->lock_obj->client].dead) {
		int h = x->lock_obj->client;
		int r = do_sync(x, h, LOCK_DRAIN_MS);
		client_check(x, h);
		if (r == -2) {
			x->timed_out = true;
			return 2;
		}
	}

	union wl_argument wa[MAX_ARGS + 4];
	struct wl_array arrs[MAX_ARGS];
	int fdarg[MAX_ARGS];
	int nwa = 0, nfd = 0;
	size_t wire = 8;
	const struct wlfz_iface_meta *newm = NULL;
	uint32_t newver = o->version;
	const char *newname = NULL;
	static uint8_t dummy[4];

	for (int j = 0; j < mm->nargs; j++) {
		const struct wlfz_arg_meta *am = &mm->args[j];
		const struct arg *t = &op->args[j];
		if (nwa >= MAX_ARGS) {
			add_skip(x, "argc");
			return 1;
		}
		switch (am->type) {
		case 'i':
		case 'u':
			if (t->kind != A_INT && t->kind != A_UINT) {
				add_skip(x, "argtype");
				return 1;
			}
			wa[nwa++].u = resolve_num(x, ci, t);
			wire += 4;
			break;
		case 'f':
			if (t->kind != A_FIXED) {
				add_skip(x, "argtype");
				return 1;
			}
			wa[nwa++].u = resolve_num(x, ci, t);
			wire += 4;
			break;
		case 's': {
			if (t->kind != A_STR) {
				add_skip(x, "argtype");
				return 1;
			}
			size_t len;
			bool isnull;
			const char *s = resolve_str(x, t, &len, &isnull);
			if (isnull && !am->allow_null) {
				if (t->src == V_NULL) {
					add_skip(x, "null");
					return 1;
				}
				s = "";
				isnull = false;
			}
			wa[nwa++].s = isnull ? NULL : s;
			wire += isnull ? 4 : 4 + pad4(strlen(s) + 1);
			break;
		}
		case 'a':
			if (t->kind != A_ARRAY) {
				add_skip(x, "argtype");
				return 1;
			}
			arrs[j].size = arrs[j].alloc = t->len;
			arrs[j].data = t->len ? t->data : dummy;
			wa[nwa++].a = &arrs[j];
			wire += 4 + pad4(t->len);
			break;
		case 'o': {
			if (t->kind != A_OBJ) {
				add_skip(x, "argtype");
				return 1;
			}
			if (t->src == V_RAWID) {
				add_skip(x, "raw_id");
				return 1;
			}
			bool isnull;
			struct obj *ao = resolve_obj(x, ci, t, &isnull);
			if (!ao && !isnull && t->src == V_LIT) {
				add_skip(x, "unknown_name");
				return 1;
			}
			if (!ao) {
				if (!am->allow_null) {
					add_skip(x, isnull ? "null" : "unresolved");
					return 1;
				}
				wa[nwa++].o = NULL;
			} else {
				if (ao->client != ci || ao->gen != o->gen) {
					add_skip(x, "cross_client");
					return 1;
				}
				if (!ao->alive || !ao->proxy) {
					add_skip(x, "dead_arg");
					return 1;
				}
				if (am->iface && (!ao->meta || strcmp(ao->meta->name, am->iface))) {
					add_skip(x, "iface");
					return 1;
				}
				wa[nwa++].o = (struct wl_object *)ao->proxy;
			}
			wire += 4;
			break;
		}
		case 'n':
			if (t->kind != A_NEWID) {
				add_skip(x, "argtype");
				return 1;
			}
			if (am->iface) {
				if (t->new_iface && strcmp(t->new_iface, am->iface)) {
					add_skip(x, "iface");
					return 1;
				}
				newm = meta_lookup(am->iface);
				newver = o->version;
			} else {
				if (!t->new_iface) {
					add_skip(x, "argtype");
					return 1;
				}
				newm = meta_lookup(t->new_iface);
				newver = t->new_ver;
				if (!newm) {
					add_skip(x, "unknown_iface");
					return 1;
				}
				if (nwa + 3 > MAX_ARGS) {
					add_skip(x, "argc");
					return 1;
				}
				wa[nwa++].s = newm->iface->name;
				wa[nwa++].u = newver;
				wire += 8 + pad4(strlen(newm->iface->name) + 1);
			}
			if (!newm) {
				add_skip(x, "unknown_iface");
				return 1;
			}
			if (c->live >= MAX_LIVE_OBJS) {
				add_skip(x, "obj_limit");
				return 1;
			}
			newname = t->str;
			wa[nwa++].o = NULL;
			wire += 4;
			break;
		case 'h':
			if (t->kind != A_FD) {
				add_skip(x, "argtype");
				return 1;
			}
			if (t->fdk == FD_CLOSED) {
				add_skip(x, "closed_fd");
				return 1;
			}
			fdarg[nfd++] = nwa;
			wa[nwa++].h = -1;
			break;
		default:
			add_skip(x, "argtype");
			return 1;
		}
	}
	if (wire > 4096) {
		add_skip(x, "too_big");
		return 1;
	}
	/* create fds last so skips above have no side effects */
	for (int i = 0, j = 0; j < mm->nargs; j++) {
		if (mm->args[j].type != 'h')
			continue;
		const char *why;
		int fd = make_fd(x, &op->args[j], &why);
		if (fd < 0) {
			for (int k = 0; k < i; k++)
				close(wa[fdarg[k]].h);
			add_skip(x, why);
			return 1;
		}
		wa[fdarg[i++]].h = fd;
	}
	uint32_t flags = mm->destructor ? WL_MARSHAL_FLAG_DESTROY : 0;
	log_client = c;
	struct wl_proxy *np = wl_proxy_marshal_array_flags(o->proxy, opcode, newm ? newm->iface : NULL,
							   newver, flags, wa);
	for (int i = 0; i < nfd; i++)
		close(wa[fdarg[i]].h);
	ev_consume(x, op);
	if (x->lock_obj) {
		if (is_lock && !strcmp(op->reqname, "unlock_and_destroy"))
			x->lock_obj = NULL;
		else if (o == x->lock_obj && !strcmp(op->reqname, "destroy"))
			x->lock_abandoned = true;
		else if (is_new_lock && x->lock_obj &&
			 (x->lock_abandoned || !lock_holder(x, x->lock_obj->client) ||
			  !x->c[x->lock_obj->client].connected ||
			  x->c[x->lock_obj->client].dead))
			x->lock_obj = NULL;
	}
	if (mm->destructor)
		obj_kill(x, o);
	/* wl_fixes.destroy_registry destroys its argument, a wl_registry:
	 * the server deletes the id, so the client forgets it as well (a
	 * later bind on this client is skip:dead) */
	if (!strcmp(o->meta->name, "wl_fixes") && !strcmp(op->reqname, "destroy_registry") &&
	    mm->nargs == 1 && op->args[0].kind == A_OBJ) {
		bool isnull;
		struct obj *reg = resolve_obj(x, ci, &op->args[0], &isnull);
		if (reg && reg->proxy && reg->client == ci) {
			wl_proxy_destroy(reg->proxy);
			obj_kill(x, reg);
		}
	}
	if (newm) {
		if (np) {
			struct obj *no = new_obj(x, ci, newm, wl_proxy_get_id(np), newver, np);
			wl_proxy_add_dispatcher(np, dispatcher, x, no);
			name_obj(x, no, newname, true);
		}
	}
	if (flush_client(x, ci, x->deadline) == -2)
		x->timed_out = true;
	client_check(x, ci);
	return x->timed_out ? 2 : 0;
}

/* write bytes (+fds on the first chunk) straight to the socket */
static int raw_send(struct ctx *x, int ci, const uint8_t *buf, size_t len, const int *fds, int nfds)
{
	struct client *c = &x->c[ci];
	size_t off = 0;
	bool fds_sent = nfds == 0;
	if (drain_if_hungup(x, ci) && wl_display_get_error(c->d))
		return -1;
	while (off < len || !fds_sent) {
		struct iovec iov = {.iov_base = (void *)(buf + off), .iov_len = len - off};
		union {
			char buf[CMSG_SPACE(sizeof(int) * MAX_FDS_MSG)];
			struct cmsghdr align;
		} cm;
		struct msghdr m = {.msg_iov = &iov, .msg_iovlen = 1};
		if (!fds_sent) {
			memset(&cm, 0, sizeof cm);
			m.msg_control = cm.buf;
			m.msg_controllen = CMSG_SPACE(sizeof(int) * nfds);
			struct cmsghdr *h = CMSG_FIRSTHDR(&m);
			h->cmsg_level = SOL_SOCKET;
			h->cmsg_type = SCM_RIGHTS;
			h->cmsg_len = CMSG_LEN(sizeof(int) * nfds);
			memcpy(CMSG_DATA(h), fds, sizeof(int) * nfds);
		}
		ssize_t r = sendmsg(c->fd, &m, MSG_NOSIGNAL | MSG_DONTWAIT);
		if (r < 0) {
			if (errno == EINTR)
				continue;
			if (errno == EAGAIN) {
				if (past_deadline(x))
					return -2;
				struct pollfd pf = {.fd = c->fd, .events = POLLOUT};
				poll(&pf, 1, 20);
				continue;
			}
			trace("    raw send: %s\n", strerror(errno));
			return -1;
		}
		fds_sent = true;
		off += (size_t)r;
		if (len == 0)
			break;
	}
	return 0;
}

static void put32(uint8_t *b, size_t *off, uint32_t v)
{
	memcpy(b + *off, &v, 4);
	*off += 4;
}

static void putbytes(uint8_t *b, size_t *off, const void *s, size_t n, bool nul)
{
	if (n)
		memcpy(b + *off, s, n);
	size_t tot = n + (nul ? 1 : 0);
	memset(b + *off + n, 0, pad4(tot) - n);
	*off += pad4(tot);
}

static int op_rawreq(struct ctx *x, const struct op *op)
{
	struct obj *o = NULL;
	int ci;
	uint32_t target;
	x->lock_off = true;     /* it may lock or unlock */
	x->lock_obj = NULL;
	if (op->name) {
		o = lookup(x, op->name);
		if (!o) {
			add_skip(x, "unknown_name");
			return 1;
		}
		const char *st = obj_state(x, o);
		if (st) {
			add_skip(x, st);
			return 1;
		}
		ci = o->client;
		target = o->id;
	} else {
		ci = op->client;
		target = (uint32_t)op->raw_target_id;
		const char *st = client_state(x, ci);
		if (st) {
			add_skip(x, st);
			return 1;
		}
	}
	struct client *c = &x->c[ci];
	const struct wlfz_msg_meta *mm = NULL;
	if (o && o->meta && op->opcode < (uint32_t)o->meta->nreq)
		mm = &o->meta->reqs[op->opcode];

	/* pass 1: size and limits, no side effects */
	size_t size = 8;
	int nfds = 0, nnew = 0;
	uint64_t shm = 0;
	for (int j = 0; j < op->nargs; j++) {
		const struct arg *t = &op->args[j];
		size_t len;
		bool isnull;
		switch (t->kind) {
		case A_INT: case A_UINT: case A_FIXED: case A_OBJ:
			size += 4;
			break;
		case A_STR:
			resolve_str(x, t, &len, &isnull);
			size += isnull ? 4 : 4 + pad4(len + 1);
			break;
		case A_ARRAY:
			size += 4 + pad4(t->len);
			break;
		case A_NEWID:
			size += 4;
			nnew++;
			if (t->new_iface)
				size += 8 + pad4(strlen(t->new_iface) + 1);
			break;
		case A_FD:
			if (t->fdk != FD_CLOSED)
				nfds++;
			if (t->fdk == FD_SHM || t->fdk == FD_SHM_RO)
				shm += t->fd_size;
			break;
		}
	}
	x->degraded_cur = false;
	if (size > 0xfffc) {
		add_skip(x, "too_big");
		return 1;
	}
	if (nfds > MAX_FDS_MSG) {
		add_skip(x, "too_many_fds");
		return 1;
	}
	if (x->shm_total + shm > MAX_SHM_TOTAL) {
		add_skip(x, "shm_limit");
		return 1;
	}
	if (nnew && c->live + nnew > MAX_LIVE_OBJS) {
		add_skip(x, "obj_limit");
		return 1;
	}
	if (ev_stale(x, op)) {
		add_skip(x, "stale");
		return 1;
	}

	/* pass 2: encode */
	uint8_t *buf = xcalloc(size + 4, 1);
	int fds[MAX_FDS_MSG];
	int nf = 0;
	size_t off = 8;
	for (int j = 0; j < op->nargs; j++) {
		const struct arg *t = &op->args[j];
		switch (t->kind) {
		case A_INT: case A_UINT: case A_FIXED:
			put32(buf, &off, resolve_num(x, ci, t));
			break;
		case A_STR: {
			size_t len;
			bool isnull;
			const char *s = resolve_str(x, t, &len, &isnull);
			if (isnull) {
				put32(buf, &off, 0);
			} else {
				put32(buf, &off, (uint32_t)(len + 1));
				putbytes(buf, &off, s, len, true);
			}
			break;
		}
		case A_ARRAY:
			put32(buf, &off, (uint32_t)t->len);
			putbytes(buf, &off, t->data, t->len, false);
			break;
		case A_OBJ: {
			uint32_t id = 0;
			if (t->src == V_RAWID) {
				id = t->num;
			} else if (t->src != V_NULL) {
				bool isnull;
				struct obj *ao = resolve_obj(x, ci, t, &isnull);
				if (ao)
					id = ao->id;
				else if (t->src == V_LIT)
					x->degraded_cur = true;
			}
			put32(buf, &off, id);
			break;
		}
		case A_NEWID: {
			const struct wlfz_iface_meta *nm = NULL;
			uint32_t ver = o ? o->version : 1;
			if (t->new_iface) {
				nm = meta_lookup(t->new_iface);
				ver = t->new_ver;
				put32(buf, &off, (uint32_t)(strlen(t->new_iface) + 1));
				putbytes(buf, &off, t->new_iface, strlen(t->new_iface), true);
				put32(buf, &off, t->new_ver);
			} else if (mm && j < mm->nargs && mm->args[j].type == 'n' && mm->args[j].iface) {
				nm = meta_lookup(mm->args[j].iface);
			}
			struct obj *no;
			if (nm) {
				/* dense id from libwayland's allocator (the server
				 * rejects sparse client ids) */
				struct wl_proxy *np = wl_proxy_create((struct wl_proxy *)c->d, nm->iface);
				if (!np) {
					no = new_obj(x, ci, nm, c->next_raw_id++, ver, NULL);
				} else {
					no = new_obj(x, ci, nm, wl_proxy_get_id(np), ver, np);
					wl_proxy_add_dispatcher(np, dispatcher, x, no);
				}
			} else {
				no = new_obj(x, ci, NULL, c->next_raw_id++, ver, NULL);
			}
			name_obj(x, no, t->str, true);
			put32(buf, &off, no->id);
			break;
		}
		case A_FD: {
			if (t->fdk == FD_CLOSED)
				break;
			const char *why;
			int fd = make_fd(x, t, &why);
			if (fd < 0)
				fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
			if (fd >= 0)
				fds[nf++] = fd;
			break;
		}
		}
	}
	put32(buf, &(size_t){0}, target);
	uint32_t w = (uint32_t)(off << 16) | (op->opcode & 0xffff);
	memcpy(buf + 4, &w, 4);
	int rc = 0;
	int f = flush_client(x, ci, x->deadline);
	if (f == -2) {
		x->timed_out = true;
		rc = 2;
	} else if (f == 0) {
		int r = raw_send(x, ci, buf, off, fds, nf);
		if (r == 0)
			ev_consume(x, op);
		if (r == -2) {
			x->timed_out = true;
			rc = 2;
		}
	}
	for (int i = 0; i < nf; i++)
		close(fds[i]);
	free(buf);
	client_check(x, ci);
	return rc;
}

static int op_raw(struct ctx *x, const struct op *op)
{
	int ci = op->client;
	const char *st = client_state(x, ci);
	if (st) {
		add_skip(x, st);
		return 1;
	}
	x->lock_off = true;     /* it may lock or unlock */
	x->lock_obj = NULL;
	x->c[ci].tainted = true;
	x->tainted_mask |= 1u << ci;
	int f = flush_client(x, ci, x->deadline);
	if (f == -2 || (f == 0 && raw_send(x, ci, op->bytes, op->nbytes, NULL, 0) == -2)) {
		x->timed_out = true;
		return 2;
	}
	client_check(x, ci);
	return 0;
}

/* 1 = a fresh connection gets a wl_display.sync reply, 0 = no reply in
 * 500 ms, -1 = program deadline hit */
static int compositor_alive(struct ctx *x, int budget_ms, bool use_deadline)
{
	const char *rt = getenv("XDG_RUNTIME_DIR"), *wd = getenv("WAYLAND_DISPLAY");
	if (!wd)
		wd = "wayland-0";
	struct sockaddr_un sa = {.sun_family = AF_UNIX};
	int n = wd[0] == '/' ? snprintf(sa.sun_path, sizeof sa.sun_path, "%s", wd)
			     : snprintf(sa.sun_path, sizeof sa.sun_path, "%s/%s", rt ? rt : "", wd);
	if (n <= 0 || (size_t)n >= sizeof sa.sun_path)
		return 0;
	int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return 0;
	int res = 0;
	if (connect(fd, (struct sockaddr *)&sa, sizeof sa) == 0) {
		uint32_t msg[3] = {1, (12u << 16) | 0, 2};
		if (send(fd, msg, sizeof msg, MSG_NOSIGNAL | MSG_DONTWAIT) == (ssize_t)sizeof msg) {
			int64_t end = now_ms() + budget_ms;
			bool prog = use_deadline && end >= x->deadline;
			if (prog)
				end = x->deadline;
			size_t got = 0;
			uint8_t buf[256];
			while (got < 12) {
				int64_t rem = end - now_ms();
				if (rem <= 0) {
					res = prog ? -1 : 0;
					break;
				}
				struct pollfd pf = {.fd = fd, .events = POLLIN};
				if (poll(&pf, 1, (int)rem) <= 0)
					continue;
				ssize_t r = recv(fd, buf, sizeof buf, MSG_DONTWAIT);
				if (r <= 0)
					break;
				got += (size_t)r;
			}
			if (got >= 12)
				res = 1;
		}
	}
	close(fd);
	return res;
}

static int op_roundtrip(struct ctx *x, const struct op *op)
{
	int ci = op->client;
	const char *st = client_state(x, ci);
	if (st) {
		add_skip(x, st);
		return 1;
	}
	struct client *cc = &x->c[ci];
	int64_t t0 = now_ms();
	/* a client that wrote raw garbage is often desynced for good: probe
	 * the compositor early instead of waiting the full 2 s */
	int r = do_sync(x, ci, cc->tainted ? TAINTED_PROBE_MS : ROUNDTRIP_TIMEOUT_MS);
	client_check(x, ci);
	if (r == 1 && cc->tainted && !cc->dead && compositor_alive(x, 500, true) != 1) {
		int rest = ROUNDTRIP_TIMEOUT_MS - (int)(now_ms() - t0);
		if (rest > 0 && !past_deadline(x)) {
			r = do_sync(x, ci, rest);
			client_check(x, ci);
		}
	}
	if (r == -2)
		return 2;
	if (r == 1) {
		/* a desynced stream (e.g. a truncated raw message) never answers
		 * our sync; if the compositor itself still answers a fresh
		 * connection, this client is just stuck: end it instead of
		 * burning the program's time budget on further roundtrips */
		int alive = compositor_alive(x, 500, true);
		if (alive == 1) {
			struct client *c = &x->c[ci];
			c->dead = true;
			c->dead_reason = "client_dead";
			jb_fmt(&x->cdead, "%s{\"client\": \"c%d\", \"op_index\": %d, \"error\": "
			       "\"stuck: no sync reply, compositor responsive\"}",
			       x->ncdead++ ? ", " : "", ci, x->cur_op);
			trace("    !! c%d stuck (compositor still responsive)\n", ci);
		} else if (alive < 0) {
			x->timed_out = true;
			return 2;
		}
		add_skip(x, "rt_timeout");
		return 1;
	}
	return 0;
}

static int op_dispatch(struct ctx *x, const struct op *op)
{
	int ci = op->client;
	const char *st = client_state(x, ci);
	if (st) {
		add_skip(x, st);
		return 1;
	}
	if (flush_client(x, ci, x->deadline) == -2)
		return 2;
	for (int i = 0; i < 64; i++) {
		if (read_events(x, ci, 0) <= 0)
			break;
		if (past_deadline(x))
			break;
	}
	client_check(x, ci);
	return x->timed_out ? 2 : 0;
}

static void state_checkpoint(struct ctx *x, int op)
{
	int64_t now = now_ms(), end = now + STATE_CHECKPOINT_MS;
	if (end > x->deadline)
		end = x->deadline;
	if (end - now >= STATE_CHECKPOINT_MIN_MS)
		target_checkpoint(op, end);
}

static int op_ctl(struct ctx *x, const struct op *op)
{
	const char *why = NULL;
	if (!target_ctl_allowed((const char *)op->bytes, op->nbytes, &why)) {
		add_skip(x, why);
		return 1;
	}
	/* while locked, arm the other connections first, so that input this
	 * command makes (synth) can be told apart from input sent before */
	if (lock_drain(x, false) == -2) {
		x->timed_out = true;
		return 2;
	}
	int64_t end = now_ms() + ROUNDTRIP_TIMEOUT_MS;
	if (end > x->deadline)
		end = x->deadline;
	switch (target_ctl((const char *)op->bytes, op->nbytes, end, &why)) {
	case CTL_OK:
		return 0;
	case CTL_FAILED:
		jb_fmt(&x->ctlfail, "%s%d", x->nctlfail++ ? ", " : "", x->cur_op);
		return 0;
	case CTL_SKIPPED:
		add_skip(x, why ? why : "ctl_error");
		return 1;
	case CTL_TIMEOUT:
		if (now_ms() >= x->deadline) {
			x->timed_out = true;
			return 2;
		}
		add_skip(x, "ctl_timeout");
		return 1;
	}
	return 1;
}

static int op_x11(struct ctx *x, const struct op *op)
{
	const char *why = NULL;
	int64_t end = now_ms() + ROUNDTRIP_TIMEOUT_MS;
	if (end > x->deadline)
		end = x->deadline;
	x11_set_op(x->cur_op);
	switch (x11_exec((const char *)op->bytes, op->nbytes, end, &why)) {
	case X11_OK:
		return 0;
	case X11_SKIPPED:
		add_skip(x, why ? why : "x11_error");
		return 1;
	case X11_TIMEOUT:
		if (now_ms() >= x->deadline) {
			x->timed_out = true;
			return 2;
		}
		add_skip(x, "x11_timeout");
		return 1;
	}
	return 1;
}

/* name NAME o:$ev:OBJ.EVENT.IDX: the live object in that event arg gets
 * the program name NAME (e.g. the wl_data_offer of a drag's enter) */
static int op_name(struct ctx *x, const struct op *op)
{
	bool isnull;
	struct obj *o = resolve_obj(x, 0, &op->args[0], &isnull);
	x->degraded_cur = false;
	if (!o || !o->alive || !o->proxy) {
		add_skip(x, "unresolved");
		return 1;
	}
	const char *st = obj_state(x, o);
	if (st) {
		add_skip(x, st);
		return 1;
	}
	name_obj(x, o, op->name, true);
	trace("    named %s#%u %s\n", o->meta ? o->meta->name : "?", o->id, op->name);
	return 0;
}

static int op_sendsize(struct ctx *x, const struct op *op)
{
	const char *st = client_state(x, op->client);
	if (st) {
		add_skip(x, st);
		return 1;
	}
	x->c[op->client].sendsize = op->ms;
	return 0;
}

static int op_wait(struct ctx *x, const struct op *op)
{
	int64_t rem = x->deadline - now_ms();
	int ms = op->ms;
	if (rem < ms)
		ms = rem > 0 ? (int)rem : 0;
	struct timespec ts = {.tv_sec = ms / 1000, .tv_nsec = (long)(ms % 1000) * 1000000};
	while (nanosleep(&ts, &ts) < 0 && errno == EINTR)
		;
	return past_deadline(x) ? 2 : 0;
}

static const char *op_names[] = {
	"connect", "disconnect", "bind", "req", "rawreq", "raw", "roundtrip", "dispatch", "ctl", "wait",
	"x11", "name", "sendsize",
};

/* ---- program driver ---- */

static char watchdog_line[1024];
static size_t watchdog_len;
static int watchdog_fd = -1;

static void watchdog(int sig)
{
	(void)sig;
	if (watchdog_fd >= 0 && watchdog_len)
		(void)!write(watchdog_fd, watchdog_line, watchdog_len);
	_exit(EXIT_TIMEOUT);
}

void run_global_init(const struct run_opts *o)
{
	g_trace = o->trace;
	x11_set_trace(o->trace);
	wl_log_set_handler_client(log_handler);
	signal(SIGPIPE, SIG_IGN);
	signal(SIGALRM, watchdog);
	if (o->result)
		watchdog_fd = fileno(o->result);
	if (target_init(o->policy_path) < 0)
		fprintf(stderr, "wlfz-client: warning: cannot read ctl policy %s; all ctl denied\n",
			o->policy_path ? o->policy_path : "(none)");
}

static void write_result(struct ctx *x, const struct program *p, FILE *out)
{
	struct jbuf b;
	jb_init(&b);
	jb_raw(&b, "{\"program\": ");
	jb_cstr(&b, p->path);
	jb_fmt(&b, ", \"ops_total\": %d, \"ops_executed\": %d, \"skipped\": [", p->nops, x->ops_executed);
	jb_raw(&b, x->skipped.s ? x->skipped.s : "");
	jb_raw(&b, "], \"degraded\": [");
	jb_raw(&b, x->degraded.s ? x->degraded.s : "");
	jb_raw(&b, "], \"protocol_errors\": [");
	jb_raw(&b, x->perrs.s ? x->perrs.s : "");
	jb_fmt(&b, "], \"events_received\": %llu, \"timeout\": %s, \"connect_failed\": %s, "
	       "\"elapsed_ms\": %lld, \"parse_error\": ",
	       (unsigned long long)x->events, x->timed_out ? "true" : "false",
	       x->connect_failed ? "true" : "false", (long long)(now_ms() - x->start));
	jb_cstr(&b, p->error);
	jb_raw(&b, ", \"client_dead\": [");
	jb_raw(&b, x->cdead.s ? x->cdead.s : "");
	jb_raw(&b, "], \"ctl_failed\": [");
	jb_raw(&b, x->ctlfail.s ? x->ctlfail.s : "");
	jb_raw(&b, "], \"lock_leaks\": [");
	jb_raw(&b, x->lockleak.s ? x->lockleak.s : "");
	jb_fmt(&b, "], \"compositor_responsive\": %s", x->timed_out ? (x->responsive ? "true" : "false") : "null");
	jb_raw(&b, ", \"tainted\": [");
	bool first = true;
	for (int i = 0; i < MAX_CLIENTS; i++)
		if (x->tainted_mask & (1u << i)) {
			jb_fmt(&b, "%s\"c%d\"", first ? "" : ", ", i);
			first = false;
		}
	jb_raw(&b, "], \"target\": ");
	jb_cstr(&b, target_name);
	if (x->data_sent || x->data_received)
		jb_fmt(&b, ", \"data\": {\"sent\": %llu, \"received\": %llu}",
		       (unsigned long long)x->data_sent, (unsigned long long)x->data_received);
	if (x11_used()) {
		static char xj[131072];
		x11_result_json(xj, sizeof xj);
		jb_raw(&b, ", \"x11\": ");
		jb_raw(&b, xj);
	}
	jb_raw(&b, "}\n");
	if (out) {
		fputs(b.s, out);
		fflush(out);
	}
	if (g_trace)
		fprintf(stderr, "result: %s", b.s);
	jb_free(&b);
}

/* the caller's time to check, not counted against the program */
#define CHECKPOINT_MS 30000

static void checkpoint_wait(void)
{
	static const char line[] = "wlfz-checkpoint\n";
	unsigned left = alarm(0);
	struct pollfd pfd = {.fd = STDIN_FILENO, .events = POLLIN};
	char buf[64];
	/* a late answer to an earlier checkpoint that timed out */
	while (poll(&pfd, 1, 0) > 0 && read(STDIN_FILENO, buf, sizeof buf) > 0)
		;
	if (write(STDOUT_FILENO, line, sizeof line - 1) == (ssize_t)(sizeof line - 1)) {
		int64_t end = now_ms() + CHECKPOINT_MS;
		int r;
		do
			r = poll(&pfd, 1, (int)(end - now_ms() > 0 ? end - now_ms() : 0));
		while (r < 0 && errno == EINTR);
		if (r > 0) {
			ssize_t n = read(STDIN_FILENO, buf, sizeof buf);
			(void)n;
		}
	}
	alarm(left ? left : 1);
}

int run_program(const struct program *p, const struct run_opts *ro)
{
	struct ctx *x = xcalloc(1, sizeof *x);
	x->p = p;
	x->o = ro;
	x->start = now_ms();
	x->deadline = x->start + PROGRAM_TIMEOUT_MS;
	for (int i = 0; i < MAX_CLIENTS; i++)
		x->c[i].fd = -1;
	jb_init(&x->skipped);
	jb_init(&x->degraded);
	jb_init(&x->perrs);
	jb_init(&x->cdead);
	jb_init(&x->ctlfail);
	jb_init(&x->lockleak);
	target_program_begin();
	x11_program_begin();
	{
		int nsync = 0;
		for (int i = 0; i < p->nops; i++)
			nsync += p->ops[i].kind == OP_CTL || p->ops[i].kind == OP_ROUNDTRIP;
		x->cp_stride = nsync / STATE_CHECKPOINTS_MAX + 1;
	}

	/* async-signal-safe fallback if something blocks unexpectedly */
	{
		struct jbuf b;
		jb_init(&b);
		jb_raw(&b, "{\"program\": ");
		jb_cstr(&b, p->path);
		jb_fmt(&b, ", \"ops_total\": %d, \"ops_executed\": 0, \"skipped\": [], \"degraded\": [], "
		       "\"protocol_errors\": [], \"events_received\": 0, \"timeout\": true, "
		       "\"connect_failed\": false, \"elapsed_ms\": %d, \"parse_error\": null, "
		       "\"watchdog\": true, \"target\": ", p->nops, PROGRAM_TIMEOUT_MS + 2000);
		jb_cstr(&b, target_name);
		jb_raw(&b, "}\n");
		watchdog_len = b.len < sizeof watchdog_line ? b.len : 0;
		if (watchdog_len)
			memcpy(watchdog_line, b.s, b.len);
		jb_free(&b);
	}
	alarm(PROGRAM_TIMEOUT_MS / 1000 + 2);

	trace("=== program %s (%d ops)\n", p->path, p->nops);
	state_checkpoint(x, -1);
	for (int i = 0; i < p->nops && !p->error; i++) {
		const struct op *op = &p->ops[i];
		x->cur_op = i;
		if (past_deadline(x))
			break;
		x->degraded_cur = false;
		trace("[%d] line %d: %s%s\n", i, op->line, op_names[op->kind],
		      op->kind == OP_BIND && op->bang ? "!" : "");
		int r = 0;
		switch (op->kind) {
		case OP_CONNECT: r = op_connect(x, op); break;
		case OP_DISCONNECT: r = op_disconnect(x, op); break;
		case OP_BIND: r = op_bind(x, op); break;
		case OP_REQ: r = op_req(x, op); break;
		case OP_RAWREQ: r = op_rawreq(x, op); break;
		case OP_RAW: r = op_raw(x, op); break;
		case OP_ROUNDTRIP: r = op_roundtrip(x, op); break;
		case OP_DISPATCH: r = op_dispatch(x, op); break;
		case OP_CTL: r = op_ctl(x, op); break;
		case OP_WAIT: r = op_wait(x, op); break;
		case OP_X11: r = op_x11(x, op); break;
		case OP_NAME: r = op_name(x, op); break;
		case OP_SENDSIZE: r = op_sendsize(x, op); break;
		}
		if (r != 1 && !x->connect_failed)
			x->ops_executed++;
		if (r == 0 && (op->kind == OP_CTL || op->kind == OP_ROUNDTRIP) &&
		    ++x->nsync % x->cp_stride == 0)
			state_checkpoint(x, i);
		if (x->degraded_cur && r != 1)
			jb_fmt(&x->degraded, "%s%d", x->ndegraded++ ? ", " : "", i);
		if (r == 2 || x->connect_failed || x->timed_out)
			break;
	}
	/* implicit final sync: collect late protocol errors, make sure the
	 * server processed everything before we hang up */
	if (!x->timed_out && !x->connect_failed) {
		x->cur_op = p->nops;
		for (int ci = 0; ci < MAX_CLIENTS; ci++) {
			if (!x->c[ci].connected || x->c[ci].dead)
				continue;
			int r = do_sync(x, ci, IMPLICIT_SYNC_MS(&x->c[ci]));
			client_check(x, ci);
			if (r == -2)
				break;
		}
		if (x->timed_out)
			x->cur_op = p->nops;
		else
			state_checkpoint(x, p->nops);
	}
	/* --checkpoint: with every window of the program still mapped and the
	 * server synced, let the caller look at the compositor's state before
	 * we hang up: write a line to stdout and wait for any input on stdin
	 * (or EOF, or CHECKPOINT_MS) */
	if (ro->checkpoint && !x->timed_out && !x->connect_failed)
		checkpoint_wait();
	/* a slow program (many waits/timeouts) is not a compositor hang: if a
	 * fresh connection still gets a sync reply, report timeout but exit 0 */
	if (x->timed_out && compositor_alive(x, 1000, false) == 1)
		x->responsive = true;
	/* X connections: a bounded final sync, then hang up */
	x11_set_op(p->nops);
	x11_program_end(now_ms() + (x->timed_out ? 100 : 500));
	xfer_close_all(x);
	for (int ci = 0; ci < MAX_CLIENTS; ci++)
		teardown_client(x, ci);
	alarm(0);
	write_result(x, p, ro->result);

	int rc = x->timed_out && !x->responsive ? EXIT_TIMEOUT :
		 x->connect_failed ? EXIT_CONNECT : EXIT_OK;
	for (int i = 0; i < x->nobjs; i++)
		free_obj(x->objs[i]);
	free(x->objs);
	for (size_t i = 0; i < x->htcap; i++)
		free(x->ht[i].key);
	free(x->ht);
	for (int i = 0; i < x->nkeep; i++)
		close(x->keep[i]);
	target_program_end();
	jb_free(&x->skipped);
	jb_free(&x->degraded);
	jb_free(&x->perrs);
	jb_free(&x->cdead);
	jb_free(&x->ctlfail);
	jb_free(&x->lockleak);
	free(x);
	return rc;
}

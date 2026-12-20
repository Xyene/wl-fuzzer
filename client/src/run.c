/* Program executor: connections, generic marshal/dispatch, raw wire, fds. */
#define _GNU_SOURCE
#include <drm/drm.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/udmabuf.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#include <wayland-client-core.h>
#include <xkbcommon/xkbcommon.h>
#include <dirent.h>
#include "target.h"
#include "wlfz.h"
#include "x11.h"

extern const struct wl_interface wlfz_wl_callback_interface;
extern const struct wl_interface wlfz_wl_registry_interface;

#define MAX_KEEP_FDS 256
#define MAX_SYNCOBJS 128
#define MAX_SHM_FDS 64
/* data transfers: source send fds being written (sendsize), receive pipe
 * read ends being drained */
#define MAX_XFER_FDS 64
/* registry roundtrip of `connect cN sec`: a listener that isn't committed
 * yet never accepts, so don't wait the full roundtrip timeout for it */
#define SEC_CONNECT_MS 50
#define TAINTED_PROBE_MS 25
/* implicit syncs (disconnect / program end); raw garbage often desyncs the
 * stream for good, and an uncommitted security-context listener never accepts,
 * so those clients only get a short grace period */
#define IMPLICIT_SYNC_MS(c) ((c)->tainted ? TAINTED_PROBE_MS : \
			     (c)->sec_unaccepted ? SEC_CONNECT_MS : ROUNDTRIP_TIMEOUT_MS)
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

#define MAX_OBJ_DEPS 4
struct obj {
	char *name;
	int client;
	int gen;
	uint32_t id;
	const struct wlfz_iface_meta *meta;
	uint32_t version;
	struct wl_proxy *proxy;
	bool alive;
	bool inert;
	bool is_display;
	bool server_created;
	uint32_t seat_caps;
	bool have_seat_caps;
	struct obj *deps[MAX_OBJ_DEPS];
	int ndeps;
	struct evrec **evs;     /* meta->nev pointers, lazily */
	uint32_t gname;         /* bound objects: the registry name of the global */
	/* wl_keyboard: the surface of the last enter without a leave, and
	 * KB_* flags */
	struct obj *kfocus;
	unsigned kb;
	/* wl_keyboard: the format of the last keymap event (if KB_KEYMAP).
	 * zwp_virtual_keyboard_v1: the format of the last keymap request
	 * sent (if vk_set), the tick it was sent at, the tick of the end of
	 * the first sync on its connection after that (0: none yet), and the
	 * registry name of the wl_seat it was made on */
	uint32_t kb_fmt;
	bool vk_set;
	uint32_t vk_fmt;
	uint64_t vk_req_tick, vk_settled_tick;
	uint32_t vk_gname;
};

/* wl_keyboard flags: a keymap came; a sync after the keyboard was made
 * returned (done); a keymap came before that sync's done (ok: the seat
 * had a keyboard when the server made it, so it got the enter of a
 * focused client then, wlr seat_client_create_keyboard) */
#define KB_KEYMAP 1u
#define KB_DONE 2u
#define KB_OK 4u
/* the seat lost the keyboard capability after this keyboard's first
 * keymap: the server made it inert then. (`inert` is set for any
 * capabilities event without the keyboard, also one the server sent
 * before it made the keyboard.) */
#define KB_CAPLOST 8u

#define MAX_ENUM_PEND 64
#define MAX_ENUM_ACCEPTED 64
struct enum_hit {
	const char *iface;
	const char *req;
	const char *arg;
	uint32_t value;
	uint32_t version;
	int op_index;
	struct obj *obj;
	struct obj *arg_objs[MAX_OBJ_DEPS];
	int n_arg_objs;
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
	bool sec_unaccepted;    /* `connect cN sec` registry sync timed out */
	bool err_logged;
	char errmsg[512];
	struct obj **srv;
	int nsrv, capsrv;
	bool salvaged;          /* peeked a wl_display.error (see peek_error) */
	uint32_t sv_id, sv_code;
	char sv_msg[512];
	int sendsize;           /* bytes written into each data source send fd */
	bool send_hold;         /* keep send fd open after writing until `drain` */
	uint64_t sync_start_ok; /* ctx.tick at the start of the last sync that returned */
	struct enum_hit enum_pend[MAX_ENUM_PEND];
	int n_enum_pend;
};

/* a data transfer fd: a source's send fd we write `left` more bytes into,
 * or (left < 0) a receive pipe's read end we drain */
struct xfer {
	int fd;
	int left, off;
	bool hold;              /* h:pipe_w_slow: not read until `drain` */
	bool hold_eof;          /* sendsize ... hold: not closed until `drain` */
	int rp;                 /* xfercheck: its ctx.rp, or -1 */
};

/* `xfercheck`: what each receive pipe's reader got, for the checks at
 * the end of the program (xfer_check_live, xfer_check_post). An X11
 * owner's text starts with a header (x11.c, X11_SEL_HDR) naming the
 * owner and the size it sends. */
#define XFER_HDR 32
#define MAX_XFER_INO 128
/* readers drain and owners answer for at least XFER_SETTLE_MS, longer
 * (at most XFER_LIVE_MS) while a reader's owner went away less than
 * XFER_NOEOF_MS ago; then a reader without EOF that long after its
 * owner went away is a finding. After the clients are gone, the
 * compositor has XFER_POST_MS to close the transfers' pipes and destroy
 * their X windows. A program that ran past XFER_LATE_MS is not checked
 * (the client must finish well before the engine's timeout). */
#define XFER_SETTLE_MS 300
#define XFER_NOEOF_MS 1000
#define XFER_LIVE_MS 1500
#define XFER_POST_MS 1000
#define XFER_LATE_MS 3500
struct rpipe {
	ino_t ino;
	uint64_t got;
	bool eof;
	char hdr[XFER_HDR + 1];
	int hdrn;
	int owner;              /* from the header, or -1 */
	uint32_t want;
	bool intact;            /* its owner, as it was at EOF (x11_xfer_owner) */
};

struct htent { char *key; struct obj *o; };

struct syncobj_ent {
	uint32_t handle;
	char *name;
};

struct shm_fd_ent {
	char *name;
	int fd;
	uint32_t size;
};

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
	int drm_fd;
	bool drm_failed;
	struct syncobj_ent syncobjs[MAX_SYNCOBJS];
	int nsyncobjs;
	struct shm_fd_ent shm_fds[MAX_SHM_FDS];
	int nshm_fds;
	struct xfer xfer[MAX_XFER_FDS];
	int nxfer;
	uint64_t data_sent, data_received;
	/* xfercheck */
	bool xcheck, xfer_full;
	struct rpipe rp[MAX_XFER_FDS];
	int nrp;
	ino_t ino[MAX_XFER_INO];        /* the transfers' pipes (rp, send fds) */
	int nino;
	ino_t wino[MAX_XFER_INO];       /* send fds: pipes the program writes */
	int nwino;
	pid_t comp_pid;
	const char *xfer_skip;
	int n_short, n_noeof, n_fd_held, n_fd_held_send, xwin_base, xwin_end;
	/* the newest h:listen_sock's address, for connect cN sec */
	struct sockaddr_un sec_addr;
	socklen_t sec_addrlen;
	int ops_executed;
	unsigned tainted_mask;
	bool responsive;        /* deadline hit, but compositor answered */
	bool degraded_cur;
	struct jbuf skipped, degraded, perrs, cdead, ctlfail;
	int nskipped, ndegraded, nperrs, ncdead, nctlfail;
	char **srv_names;       /* unique cN_IFACE_K names adopted during the run */
	int nsrv_names, capsrv_names;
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
	/* keyboard-focus delivery check (KEY_F20 = evdev 190 sent at checkpoint) */
#define FOCUS_PROBE_KEY 190u
#define MAX_CLIENT_APPIDS 8
	bool focus_probing;
	bool focus_grab_proto;
	unsigned focus_hit_mask;
	char *client_app_ids[MAX_CLIENTS][MAX_CLIENT_APPIDS];
	int n_client_app_ids[MAX_CLIENTS];
	/* surfaces, for the frame-callback liveness check and the keyboard
	 * focus report (kbd) */
#define MAX_FRAME_SURFS 64
	struct {
		struct obj *surf;
		struct obj *xs;
		struct obj *tl;
		char *app_id;
		/* kbd: role ('t'oplevel, 'p'opup, 's'ubsurface, 'l'ayer,
		 * loc'k'), the popup's parent xdg_surface or the subsurface's
		 * parent wl_surface, and the toplevel's last app_id and title
		 * as sent (also when empty) */
		char role;
		struct obj *parent;
		char *k_app_id;
		char *k_title;
		bool pend_damage;
		bool pend_attach;
		bool pend_buf;
		bool has_buf;
		struct obj *pend_cb;
		struct obj *last_cb;
		bool last_damaged;
		bool last_done;
		bool live_at_cp;
		int commit_op;
		int64_t commit_ms;
		int64_t since_ctl_ms;
	} fsurfs[MAX_FRAME_SURFS];
	int nfsurfs;
	bool fsurfs_full;       /* a surface was made with the table full */
	/* keyboard focus report (checkpoint command 'k'): wl_keyboard
	 * enter/leave events so far; an xdg_popup.grab was sent (a popup
	 * grab drops enters, wlr xdg_keyboard_grab_enter, and nothing
	 * resends them when it ends) */
	uint64_t kbd_events;
	bool kbd_grab;
	bool kbd_stable;
	struct jbuf kbdj;       /* the report, made at the checkpoint */
	/* keymap report (kbd_keymap_stale): virtual keyboards made so far;
	 * raw requests were sent (they may make, or upload a keymap to,
	 * one the client does not know of); live wl_keyboards compared with
	 * the virtual keyboard's last upload, and those whose last keymap
	 * did not match it (one entry per got/want pair) */
	uint64_t tick;
	int nvk;
	bool kmap_off;
	int kmap_judged;
	bool kmap_final;        /* checked after the final sync */
	struct jbuf kmap_stale;
	int nkmap_stale;
	unsigned kmap_seen;     /* bit got * 2 + want: an entry was made */
	bool frame_bad_buf;
	int64_t last_ctl_ms;
	/* invalid-enum conformance oracle: requests with invalid enum/bitfield
	 * args that survived a subsequent roundtrip without disconnecting */
	struct enum_hit enum_acc[MAX_ENUM_ACCEPTED];
	int n_enum_acc;
	bool enum_no_allowlist;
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
	if (x->o->interactive) {
		fprintf(stdout, "wlfz-skip %d %s\n", x->cur_op, reason);
		fflush(stdout);
	}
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
	if (x->o->interactive) {
		fprintf(stdout, "wlfz-obj c%d %s %s#%u\n", o->client, name,
			o->meta ? o->meta->name : "?", o->id);
		fflush(stdout);
	}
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
static void xfer_note_send(struct ctx *x, int fd);

static int dispatcher(const void *data, void *target, uint32_t opcode,
		      const struct wl_message *msg, union wl_argument *args);

static void record_srv_name(struct ctx *x, const char *nm)
{
	if (x->nsrv_names >= 256)
		return;
	for (int i = 0; i < x->nsrv_names; i++)
		if (!strcmp(x->srv_names[i], nm))
			return;
	if (x->nsrv_names == x->capsrv_names) {
		int nc = x->capsrv_names ? x->capsrv_names * 2 : 16;
		char **n = realloc(x->srv_names, (size_t)nc * sizeof *n);
		if (!n)
			exit(EXIT_INTERNAL);
		x->srv_names = n;
		x->capsrv_names = nc;
	}
	x->srv_names[x->nsrv_names++] = xstrdup(nm);
}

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
		record_srv_name(x, nm);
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

static void fmt_event_args(FILE *out, const struct wl_message *msg, union wl_argument *args)
{
	int si = 0;
	for (const char *s = msg->signature; *s; s++) {
		if ((*s >= '0' && *s <= '9') || *s == '?')
			continue;
		if (si)
			fputs(", ", out);
		union wl_argument *a = &args[si];
		switch (*s) {
		case 'i': fprintf(out, "%d", a->i); break;
		case 'u': fprintf(out, "%u", a->u); break;
		case 'f': fprintf(out, "%f", wl_fixed_to_double(a->f)); break;
		case 's': fprintf(out, "\"%.60s\"", a->s ? a->s : "(null)"); break;
		case 'o': fprintf(out, "#%u", a->o ? wl_proxy_get_id((struct wl_proxy *)a->o) : 0); break;
		case 'n': fprintf(out, "new#%u", a->o ? wl_proxy_get_id((struct wl_proxy *)a->o) : 0); break;
		case 'a': fprintf(out, "array[%zu]", a->a ? a->a->size : 0); break;
		case 'h': fprintf(out, "fd%d", a->h); break;
		}
		si++;
	}
}

static void trace_event(struct ctx *x, struct obj *o, const struct wl_message *msg,
			union wl_argument *args)
{
	if (g_trace) {
		fprintf(stderr, "  [ev c%d] %s#%u.%s(", o ? o->client : -1,
			o && o->meta ? o->meta->name : "?", o ? o->id : 0, msg->name);
		fmt_event_args(stderr, msg, args);
		fputs(")\n", stderr);
	}
	if (x->o->interactive) {
		fprintf(stdout, "wlfz-ev c%d %s %s#%u.%s(", o ? o->client : -1,
			o && o->name ? o->name : "-",
			o && o->meta ? o->meta->name : "?", o ? o->id : 0, msg->name);
		fmt_event_args(stdout, msg, args);
		fputs(")\n", stdout);
		fflush(stdout);
	}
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
	trace_event(x, o, msg, args);
	lock_event(x, o, msg, args);
	int ci = o ? o->client : -1;
	if (x->focus_probing && o && o->meta && ci >= 0 && ci < MAX_CLIENTS &&
	    !strcmp(o->meta->name, "wl_keyboard") && !strcmp(msg->name, "key") &&
	    args[2].u == FOCUS_PROBE_KEY && args[3].u == 1)
		x->focus_hit_mask |= (1u << ci);
	if (o && o->meta && !strcmp(o->meta->name, "wl_keyboard")) {
		if (!strcmp(msg->name, "keymap")) {
			o->kb |= KB_KEYMAP;
			o->kb_fmt = args[0].u;
		} else if (!strcmp(msg->name, "enter") || !strcmp(msg->name, "leave")) {
			struct obj *s = args[1].o ?
				wl_proxy_get_user_data((struct wl_proxy *)args[1].o) : NULL;
			if (msg->name[0] == 'e')
				o->kfocus = s;
			else if (!s || s == o->kfocus)
				o->kfocus = NULL;
			x->kbd_events++;
		}
	}
	if (o && o->meta && !strcmp(o->meta->name, "wl_callback") && !strcmp(msg->name, "done")) {
		for (int k = 0; k < x->nfsurfs; k++)
			if (x->fsurfs[k].last_cb == o)
				x->fsurfs[k].last_done = true;
	}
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
	bool is_send = o && o->meta && mm && !strcmp(mm->name, "send") &&
	    (!strcmp(o->meta->name, "wl_data_source") ||
	     !strcmp(o->meta->name, "zwp_primary_selection_source_v1") ||
	     !strcmp(o->meta->name, "zwlr_data_control_source_v1") ||
	     !strcmp(o->meta->name, "ext_data_control_source_v1")) &&
	    msg->signature[strcspn(msg->signature, "h")] == 'h';
	if (is_send) {
		int hi = 0;
		for (const char *s = msg->signature; *s && *s != 'h'; s++)
			if (!((*s >= '0' && *s <= '9') || *s == '?'))
				hi++;
		if (hi < MAX_ARGS && args[hi].h >= 0) {
			xfer_note_send(x, args[hi].h);
			if (c && (c->sendsize > 0 || c->send_hold) &&
			    xfer_add(x, args[hi].h, c->sendsize)) {
				x->xfer[x->nxfer - 1].hold_eof = c->send_hold;
				keep_h = hi;
			}
		}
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
	} else if (o && mm && (!strcmp(mm->name, "closed") || !strcmp(mm->name, "finished") ||
			       !strcmp(mm->name, "failed") || !strcmp(mm->name, "cancelled") ||
			       !strcmp(mm->name, "removed") || !strcmp(mm->name, "stopped"))) {
		o->inert = true;
	}
	if (o && o->meta && mm && ci >= 0 &&
	    !strcmp(o->meta->name, "wl_seat") && !strcmp(mm->name, "capabilities")) {
		o->seat_caps = args[0].u;
		o->have_seat_caps = true;
		for (int i = 0; i < x->nobjs; i++) {
			struct obj *oo = x->objs[i];
			if (oo->client != ci || !oo->alive || !oo->meta)
				continue;
			bool from_seat = false;
			for (int k = 0; k < oo->ndeps; k++)
				if (oo->deps[k] == o)
					from_seat = true;
			if (!from_seat)
				continue;
			if ((!strcmp(oo->meta->name, "wl_pointer") && !(o->seat_caps & 1u)) ||
			    (!strcmp(oo->meta->name, "wl_keyboard") && !(o->seat_caps & 2u)) ||
			    (!strcmp(oo->meta->name, "wl_touch") && !(o->seat_caps & 4u)))
				oo->inert = true;
			if (!strcmp(oo->meta->name, "wl_keyboard") && !(o->seat_caps & 2u) &&
			    (oo->kb & KB_KEYMAP))
				oo->kb |= KB_CAPLOST;
		}
	}
	if (o && o->meta && mm && ci >= 0 &&
	    ((!strcmp(o->meta->name, "wl_data_device") &&
	      (!strcmp(mm->name, "leave") || !strcmp(mm->name, "drop"))) ||
	     (!strcmp(o->meta->name, "wl_data_source") && !strcmp(mm->name, "cancelled")))) {
		for (int i = 0; i < x->nobjs; i++) {
			struct obj *oo = x->objs[i];
			if (oo->client == ci && oo->alive && oo->meta &&
			    !strcmp(oo->meta->name, "wl_data_offer"))
				oo->inert = true;
		}
	}
	return 0;
}

static bool obj_is_inert_d(const struct obj *o, int depth)
{
	if (!o || !o->alive || o->inert)
		return true;
	if (depth <= 0)
		return false;
	for (int i = 0; i < o->ndeps; i++) {
		if (obj_is_inert_d(o->deps[i], depth - 1))
			return true;
	}
	return false;
}

static bool obj_is_inert(const struct obj *o)
{
	return obj_is_inert_d(o, 4);
}

static bool enum_value_valid(const struct wlfz_enum_meta *en, const char *req_proto,
			     uint32_t obj_ver, uint32_t val)
{
	if (!en || en->nentries <= 0)
		return true;
	bool same_proto = req_proto && en->protocol && !strcmp(req_proto, en->protocol);
	if (en->bitfield) {
		uint32_t mask = 0;
		for (int i = 0; i < en->nentries; i++) {
			if (!same_proto || (uint32_t)en->entries[i].since <= obj_ver)
				mask |= en->entries[i].value;
		}
		return (val & ~mask) == 0;
	}
	for (int i = 0; i < en->nentries; i++) {
		if ((!same_proto || (uint32_t)en->entries[i].since <= obj_ver) &&
		    en->entries[i].value == val)
			return true;
	}
	return false;
}

/* Requests whose XML specification explicitly permits ignoring or clamping
 * invalid enum values, or legacy pre-enum boolean arguments. */
struct enum_allow_entry {
	const char *iface;
	const char *req;
	const char *arg;
	uint32_t max_ver; /* 0 = all versions; >0 = only when obj version <= max_ver */
};

static const struct enum_allow_entry enum_allowlist[] = {
	/* wlr-layer-shell-unstable-v1 v1..v3 treated keyboard_interactivity as
	 * a boolean (0 vs non-zero); v4 converted it to an enum and added
	 * invalid_keyboard_interactivity. */
	{"zwlr_layer_surface_v1", "set_keyboard_interactivity", "keyboard_interactivity", 3},
	/* wayland.xml: "The compositor is free to ignore this parameter." */
	{"wl_shell_surface", "set_fullscreen", "method", 0},
	/* fullscreen-shell-unstable-v1.xml: "The compositor is free to ignore this parameter." */
	{"zwp_fullscreen_shell_v1", "present_surface", "method", 0},
	{NULL, NULL, NULL, 0},
};

static bool enum_allowlisted(const struct ctx *x, const char *iface, const char *req,
			     const char *arg, uint32_t ver)
{
	if (x->enum_no_allowlist)
		return false;
	for (const struct enum_allow_entry *e = enum_allowlist; e->iface; e++) {
		if (!strcmp(e->iface, iface) && !strcmp(e->req, req) && !strcmp(e->arg, arg) &&
		    (e->max_ver == 0 || ver <= e->max_ver))
			return true;
	}
	return false;
}

static void enum_record_pending(struct ctx *x, int ci, const char *iface, const char *req,
				const char *arg, uint32_t val, uint32_t ver, struct obj *o,
				struct obj *const *arg_objs, int n_arg_objs)
{
	struct client *c = &x->c[ci];
	for (int i = 0; i < c->n_enum_pend; i++) {
		if (!strcmp(c->enum_pend[i].iface, iface) &&
		    !strcmp(c->enum_pend[i].req, req) &&
		    !strcmp(c->enum_pend[i].arg, arg))
			return;
	}
	if (c->n_enum_pend < MAX_ENUM_PEND) {
		struct enum_hit *h = &c->enum_pend[c->n_enum_pend++];
		*h = (struct enum_hit){
			.iface = iface, .req = req, .arg = arg,
			.value = val, .version = ver, .op_index = x->cur_op,
			.obj = o, .n_arg_objs = n_arg_objs,
		};
		for (int k = 0; k < n_arg_objs && k < MAX_OBJ_DEPS; k++)
			h->arg_objs[k] = arg_objs[k];
	}
}

static bool enum_hit_inert(const struct enum_hit *h)
{
	if (h->obj && obj_is_inert(h->obj))
		return true;
	for (int k = 0; k < h->n_arg_objs; k++)
		if (h->arg_objs[k] && obj_is_inert(h->arg_objs[k]))
			return true;
	return false;
}

static void enum_commit_pending(struct ctx *x, int ci)
{
	struct client *c = &x->c[ci];
	if (c->dead || c->tainted || c->n_enum_pend == 0) {
		c->n_enum_pend = 0;
		return;
	}
	for (int i = 0; i < c->n_enum_pend; i++) {
		const struct enum_hit *h = &c->enum_pend[i];
		if (enum_hit_inert(h))
			continue;
		bool dup = false;
		for (int k = 0; k < x->n_enum_acc; k++) {
			if (!strcmp(x->enum_acc[k].iface, h->iface) &&
			    !strcmp(x->enum_acc[k].req, h->req) &&
			    !strcmp(x->enum_acc[k].arg, h->arg)) {
				dup = true;
				break;
			}
		}
		if (!dup && x->n_enum_acc < MAX_ENUM_ACCEPTED) {
			x->enum_acc[x->n_enum_acc++] = *h;
			trace("    !! enum accepted: %s.%s.%s=%u (v%u, op %d)\n",
			      h->iface, h->req, h->arg, h->value, h->version, h->op_index);
		}
	}
	c->n_enum_pend = 0;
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
	c->n_enum_pend = 0;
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
		if (x->o->interactive) {
			fprintf(stdout, "wlfz-error c%d %s#%u %u %s\n", ci,
				iname ? iname : "?", id, code, c->errmsg);
			fflush(stdout);
		}
	} else {
		c->dead_reason = "client_dead";
		struct jbuf *b = &x->cdead;
		jb_fmt(b, "%s{\"client\": \"c%d\", \"op_index\": %d, \"error\": ",
		       x->ncdead++ ? ", " : "", ci, x->cur_op);
		jb_cstr(b, strerror(err));
		jb_raw(b, "}");
		trace("    !! c%d libwayland failure: %s\n", ci, strerror(err));
		if (x->o->interactive) {
			fprintf(stdout, "wlfz-dead c%d %s\n", ci, strerror(err));
			fflush(stdout);
		}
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

/* a sync on ci returned: every keyboard ci made before it has had its
 * keymap by now if the seat had a keyboard when the server made it */
static void kbd_commit(struct ctx *x, int ci)
{
	for (int i = 0; i < x->nobjs; i++) {
		struct obj *o = x->objs[i];
		if (o->client != ci || o->gen != x->c[ci].gen || (o->kb & KB_DONE) ||
		    !o->meta || strcmp(o->meta->name, "wl_keyboard"))
			continue;
		o->kb |= KB_DONE;
		if (o->kb & KB_KEYMAP)
			o->kb |= KB_OK;
	}
}

/* a sync on ci that started at tick t0 returned at t1: the server has
 * handled each keymap request sent on ci before t0, and sent its
 * wl_keyboard.keymap events to every client by t1 */
static void kmap_settle(struct ctx *x, int ci, uint64_t t0, uint64_t t1)
{
	for (int i = 0; i < x->nobjs; i++) {
		struct obj *o = x->objs[i];
		if (o->client == ci && o->gen == x->c[ci].gen && o->vk_set &&
		    !o->vk_settled_tick && o->vk_req_tick < t0)
			o->vk_settled_tick = t1;
	}
}

static bool global_gone(const struct client *c, uint32_t gname)
{
	for (int i = 0; i < c->nglobals; i++)
		if (c->globals[i].name == gname && c->globals[i].removed)
			return true;
	return false;
}

static bool kmap_conn_ok(struct ctx *x, const struct obj *o)
{
	const struct client *c = &x->c[o->client];
	return o->gen == c->gen && c->connected && !c->dead && !c->tainted;
}

/* kbd_keymap_stale: with one virtual keyboard made in the program, each
 * live wl_keyboard of its seat must have last got a keymap of the format
 * the virtual keyboard last uploaded, once syncs show that the server
 * handled the upload and that the keyboard's connection has read what
 * the server sent it then. Whether the virtual keyboard is the seat's
 * keyboard is for the caller to tell (sway: statecheck.check_kbd_keymap,
 * from the seats' devices and the program's commands). */
static void kmap_check(struct ctx *x)
{
	if (x->nvk != 1 || x->kmap_off)
		return;
	struct obj *vk = NULL;
	for (int i = 0; i < x->nobjs && !vk; i++)
		if (x->objs[i]->meta && !strcmp(x->objs[i]->meta->name, "zwp_virtual_keyboard_v1"))
			vk = x->objs[i];
	if (!vk || !vk->alive || vk->inert || !vk->vk_set || !vk->vk_settled_tick ||
	    !vk->vk_gname || !kmap_conn_ok(x, vk) || global_gone(&x->c[vk->client], vk->vk_gname))
		return;
	for (int i = 0; i < x->nobjs; i++) {
		struct obj *k = x->objs[i];
		/* a keyboard made while the seat had no keyboard is inert and
		 * gets no keymap; one that got a keymap is live until the
		 * capability goes (KB_CAPLOST) */
		if (!k->meta || strcmp(k->meta->name, "wl_keyboard") || !k->alive ||
		    (k->kb & (KB_KEYMAP | KB_DONE | KB_CAPLOST)) != (KB_KEYMAP | KB_DONE) ||
		    !kmap_conn_ok(x, k))
			continue;
		const struct obj *seat = NULL;
		for (int d = 0; d < k->ndeps; d++)
			if (k->deps[d] && k->deps[d]->meta && !strcmp(k->deps[d]->meta->name, "wl_seat"))
				seat = k->deps[d];
		if (!seat || !seat->alive || seat->inert || seat->gname != vk->vk_gname ||
		    global_gone(&x->c[k->client], seat->gname))
			continue;
		/* the keyboard's connection must have synced after the upload
		 * (same connection) or after the server handled it */
		uint64_t need = k->client == vk->client ? vk->vk_req_tick : vk->vk_settled_tick;
		if (x->c[k->client].sync_start_ok <= need)
			continue;
		x->kmap_judged++;
		if (k->kb_fmt == vk->vk_fmt)
			continue;
		unsigned bit = 1u << ((k->kb_fmt ? 2 : 0) + (vk->vk_fmt ? 1 : 0));
		if (x->kmap_seen & bit)
			continue;
		x->kmap_seen |= bit;
		jb_fmt(&x->kmap_stale, "%s{\"op\": %d, \"client\": \"c%d\", \"got\": %u, \"want\": %u}",
		       x->nkmap_stale++ ? ", " : "", x->cur_op, k->client, k->kb_fmt, vk->vk_fmt);
	}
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
	uint64_t t0 = ++x->tick;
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
	if (rc == 0 && !c->dead && !wl_display_get_error(c->d)) {
		enum_commit_pending(x, ci);
		kbd_commit(x, ci);
		c->sync_start_ok = t0;
		kmap_settle(x, ci, t0, ++x->tick);
	} else if (rc == -1) {
		c->n_enum_pend = 0;
	}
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
	x->xfer[x->nxfer++] = (struct xfer){.fd = fd, .left = left, .rp = -1};
	return true;
}

static void ino_add(ino_t *set, int *n, ino_t ino)
{
	for (int i = 0; i < *n; i++)
		if (set[i] == ino)
			return;
	if (*n < MAX_XFER_INO)
		set[(*n)++] = ino;
}

static bool ino_has(const ino_t *set, int n, ino_t ino)
{
	for (int i = 0; i < n; i++)
		if (set[i] == ino)
			return true;
	return false;
}

/* xfercheck: a send fd of one of the program's sources */
static void xfer_note_send(struct ctx *x, int fd)
{
	struct stat st;
	if (!x->xcheck || fstat(fd, &st) < 0 || !S_ISFIFO(st.st_mode))
		return;
	if (x->nino >= MAX_XFER_INO || x->nwino >= MAX_XFER_INO)
		x->xfer_full = true;
	ino_add(x->ino, &x->nino, st.st_ino);
	ino_add(x->wino, &x->nwino, st.st_ino);
}

/* xfercheck: follow the read end fd of a receive pipe; its index or -1 */
static int rp_new(struct ctx *x, int fd)
{
	struct stat st;
	if (x->nrp >= MAX_XFER_FDS || x->nino >= MAX_XFER_INO || fstat(fd, &st) < 0) {
		x->xfer_full = true;
		return -1;
	}
	x->rp[x->nrp] = (struct rpipe){.ino = st.st_ino, .owner = -1};
	ino_add(x->ino, &x->nino, st.st_ino);
	return x->nrp++;
}

static void rp_got(struct ctx *x, int i, const char *b, size_t n)
{
	struct rpipe *r = &x->rp[i];
	r->got += n;
	for (size_t k = 0; k < n && r->hdrn < XFER_HDR; k++)
		r->hdr[r->hdrn++] = b[k];
	if (r->hdrn == XFER_HDR && r->owner < 0 && r->hdr[XFER_HDR - 1] == '\n') {
		int id;
		unsigned want;
		r->hdr[XFER_HDR] = '\0';
		if (sscanf(r->hdr, "wlfz-xsel owner=%2d size=%7u", &id, &want) == 2 && id >= 0) {
			r->owner = id;
			r->want = want;
		}
	}
}

static void rp_eof(struct ctx *x, int i)
{
	struct rpipe *r = &x->rp[i];
	int64_t gone;
	r->eof = true;
	if (r->owner >= 0)
		x11_xfer_refresh(now_ms() + 200);
	if (r->owner >= 0 && !x11_xfer_owner(r->owner, &r->intact, &gone))
		r->intact = false;
}

/* move data on every transfer fd without blocking: called before each
 * Wayland read, i.e. only while the program syncs or dispatches */
static void xfer_pump(struct ctx *x)
{
	static char buf[65536];
	for (int i = 0; i < x->nxfer; i++) {
		struct xfer *f = &x->xfer[i];
		bool done = false;
		if (f->hold)
			continue;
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
				done = (f->left == 0 && !f->hold_eof) ||
					(n < 0 && errno != EINTR && errno != EAGAIN &&
					 errno != EWOULDBLOCK);
				if ((f->left == 0 && f->hold_eof) ||
				    (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)))
					break;
			} else if (f->left == 0) {
				done = !f->hold_eof;
				break;
			} else {
				n = read(f->fd, buf, sizeof buf);
				if (n > 0) {
					x->data_received += (uint64_t)n;
					if (f->rp >= 0)
						rp_got(x, f->rp, buf, (size_t)n);
				}
				done = n == 0 || (n < 0 && errno != EINTR && errno != EAGAIN &&
						  errno != EWOULDBLOCK);
				if (n == 0 && f->rp >= 0)
					rp_eof(x, f->rp);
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

static void fill_shm_pattern(uint32_t *px, const struct arg *t)
{
	uint32_t w = t->fd_w, h = t->fd_h;
	switch (t->fd_pat) {
	case SHM_PAT_SOLID: {
		uint32_t c = t->fd_colors[0];
		size_t n = (size_t)w * h;
		for (size_t i = 0; i < n; i++)
			px[i] = c;
		break;
	}
	case SHM_PAT_QUAD: {
		uint32_t hw = w / 2, hh = h / 2;
		for (uint32_t y = 0; y < h; y++) {
			uint32_t c0 = y < hh ? t->fd_colors[0] : t->fd_colors[2];
			uint32_t c1 = y < hh ? t->fd_colors[1] : t->fd_colors[3];
			uint32_t *row = px + (size_t)y * w;
			for (uint32_t x = 0; x < w; x++)
				row[x] = x < hw ? c0 : c1;
		}
		break;
	}
	case SHM_PAT_CHECKER: {
		uint32_t cell = t->fd_cell ? t->fd_cell : 1;
		for (uint32_t y = 0; y < h; y++) {
			uint32_t cy = y / cell;
			uint32_t *row = px + (size_t)y * w;
			for (uint32_t x = 0; x < w; x++)
				row[x] = (((x / cell) + cy) & 1u) ? t->fd_colors[1] : t->fd_colors[0];
		}
		break;
	}
	case SHM_PAT_NONE:
		break;
	}
}

/* receive: the fd goes to a receive request (xfercheck follows its pipe).
 * sync_name: optional name (from the op's new_id arg) for FD_SYNCOBJ so
 * `syncobj_signal` can signal it later. */
static int make_fd(struct ctx *x, const struct arg *t, bool receive,
		   const char *sync_name, const char **why)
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
		if ((t->fd_pat != SHM_PAT_NONE || t->fd_byte) && t->fd_size) {
			void *m = mmap(NULL, t->fd_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
			if (m != MAP_FAILED) {
				if (t->fd_pat != SHM_PAT_NONE)
					fill_shm_pattern((uint32_t *)m, t);
				else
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
	case FD_UDMABUF: {
		long pg = sysconf(_SC_PAGESIZE);
		size_t page = pg > 0 ? (size_t)pg : 4096;
		size_t alloc_sz = ((size_t)t->fd_size + page - 1) & ~(page - 1);
		if (alloc_sz == 0 || alloc_sz > MAX_SHM_ONE || x->shm_total + alloc_sz > MAX_SHM_TOTAL) {
			*why = "shm_limit";
			return -1;
		}
		int mfd = memfd_create("wlfz-udmabuf", MFD_CLOEXEC | MFD_ALLOW_SEALING);
		if (mfd < 0)
			return -1;
		if (ftruncate(mfd, (off_t)alloc_sz) < 0) {
			close(mfd);
			return -1;
		}
		if (t->fd_byte) {
			void *m = mmap(NULL, alloc_sz, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
			if (m != MAP_FAILED) {
				memset(m, t->fd_byte, t->fd_size);
				munmap(m, alloc_sz);
			}
		}
		if (fcntl(mfd, F_ADD_SEALS, F_SEAL_SHRINK) < 0) {
			close(mfd);
			return -1;
		}
		int dev = open(udmabuf_dev_path(), O_RDWR | O_CLOEXEC);
		if (dev < 0) {
			close(mfd);
			*why = "no_udmabuf";
			return -1;
		}
		struct udmabuf_create create = {
			.memfd = (uint32_t)mfd,
			.flags = UDMABUF_FLAGS_CLOEXEC,
			.offset = 0,
			.size = alloc_sz,
		};
		fd = ioctl(dev, UDMABUF_CREATE, &create);
		close(dev);
		close(mfd);
		if (fd < 0)
			return -1;
		x->shm_total += alloc_sz;
		return fd;
	}
	case FD_SYNCOBJ: {
		if (x->nsyncobjs >= MAX_SYNCOBJS) {
			*why = "syncobj_limit";
			return -1;
		}
		if (x->drm_fd < 0) {
			if (!x->drm_failed) {
				x->drm_fd = open(drm_render_dev_path(), O_RDWR | O_CLOEXEC);
				if (x->drm_fd < 0)
					x->drm_failed = true;
			}
			if (x->drm_fd < 0) {
				*why = "no_drm";
				return -1;
			}
		}
		struct drm_syncobj_create cr = { .flags = 0 };
		if (ioctl(x->drm_fd, DRM_IOCTL_SYNCOBJ_CREATE, &cr) < 0) {
			*why = "no_syncobj";
			return -1;
		}
		if (t->fd_has_point) {
			uint32_t h = cr.handle;
			uint64_t pt = t->fd_point;
			struct drm_syncobj_timeline_array ta = {
				.handles = (uint64_t)(uintptr_t)&h,
				.points = (uint64_t)(uintptr_t)&pt,
				.count_handles = 1,
				.flags = 0,
			};
			if (ioctl(x->drm_fd, DRM_IOCTL_SYNCOBJ_TIMELINE_SIGNAL, &ta) < 0) {
				struct drm_syncobj_destroy des = { .handle = cr.handle };
				ioctl(x->drm_fd, DRM_IOCTL_SYNCOBJ_DESTROY, &des);
				*why = "no_syncobj";
				return -1;
			}
		}
		struct drm_syncobj_handle exp = {
			.handle = cr.handle,
			.flags = 0,
			.fd = -1,
		};
		if (ioctl(x->drm_fd, DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD, &exp) < 0 || exp.fd < 0) {
			struct drm_syncobj_destroy des = { .handle = cr.handle };
			ioctl(x->drm_fd, DRM_IOCTL_SYNCOBJ_DESTROY, &des);
			*why = "no_syncobj";
			return -1;
		}
		fcntl(exp.fd, F_SETFD, FD_CLOEXEC);
		x->syncobjs[x->nsyncobjs].handle = cr.handle;
		x->syncobjs[x->nsyncobjs].name = sync_name ? xstrdup(sync_name) : NULL;
		x->nsyncobjs++;
		return exp.fd;
	}
	case FD_NAMED: {
		struct shm_fd_ent *ent = NULL;
		for (int i = 0; i < x->nshm_fds; i++)
			if (!strcmp(x->shm_fds[i].name, t->str)) {
				ent = &x->shm_fds[i];
				break;
			}
		if (!ent) {
			*why = "unknown_fd";
			return -1;
		}
		if (ent->fd < 0) {
			*why = "fd_closed";
			return -1;
		}
		fd = fcntl(ent->fd, F_DUPFD_CLOEXEC, 0);
		if (fd < 0)
			return -1;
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
	case FD_PIPE_W_SLOW:
		if (pipe2(p, O_CLOEXEC | O_NONBLOCK) < 0)
			return -1;
		if (t->fdk == FD_PIPE_R) {
			keep_fd(x, p[1]);
			return p[0];
		}
		/* the write end goes to a data offer's receive (or the like):
		 * read what arrives, as the receiving client would; a slow
		 * reader (h:pipe_w_slow) only from `drain` on */
		{
			int xi = x->nxfer;
			if (!xfer_add(x, p[0], -1)) {
				keep_fd(x, p[0]);
				if (x->xcheck)
					x->xfer_full = true;
			} else {
				x->xfer[xi].hold = t->fdk == FD_PIPE_W_SLOW;
				if (x->xcheck && receive)
					x->xfer[xi].rp = rp_new(x, p[0]);
			}
		}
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
	if (x->xcheck && !x->comp_pid && !op->sec) {
		/* xfercheck: whose fds to look at after the program */
		struct ucred cr;
		socklen_t cl = sizeof cr;
		if (getsockopt(c->fd, SOL_SOCKET, SO_PEERCRED, &cr, &cl) == 0)
			x->comp_pid = cr.pid;
	}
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
	if (r == 1) {
		if (op->sec)
			c->sec_unaccepted = true;
		trace("    connect: registry roundtrip timed out\n");
	}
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
	no->gname = g->name;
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
	uint32_t arg_uval[MAX_ARGS] = {0};
	struct obj *arg_objs[MAX_OBJ_DEPS];
	int n_arg_objs = 0;
	bool any_arg_inert = false;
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
			arg_uval[j] = resolve_num(x, ci, t);
			wa[nwa++].u = arg_uval[j];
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
				if (obj_is_inert(ao))
					any_arg_inert = true;
				if (n_arg_objs < MAX_OBJ_DEPS)
					arg_objs[n_arg_objs++] = ao;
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
	/* create fds last so skips above have no side effects; xfercheck
	 * follows the pipes given to a receive */
	bool receive = !strcmp(op->reqname, "receive");
	for (int i = 0, j = 0; j < mm->nargs; j++) {
		if (mm->args[j].type != 'h')
			continue;
		const char *why;
		int fd = make_fd(x, &op->args[j], receive, newname, &why);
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
	if (!c->tainted && !obj_is_inert(o) && !any_arg_inert) {
		for (int j = 0; j < mm->nargs; j++) {
			const struct wlfz_arg_meta *am = &mm->args[j];
			if (!am->en)
				continue;
			if (!enum_value_valid(am->en, o->meta->protocol, o->version, arg_uval[j]) &&
			    !enum_allowlisted(x, o->meta->name, mm->name, am->name, o->version)) {
				enum_record_pending(x, ci, o->meta->name, mm->name, am->name,
						    arg_uval[j], o->version,
						    mm->destructor ? NULL : o,
						    arg_objs, n_arg_objs);
			}
		}
	}
	if (!strcmp(o->meta->name, "zwlr_output_configuration_v1") &&
	    (!strcmp(op->reqname, "apply") || !strcmp(op->reqname, "test")))
		o->inert = true;
	if (!strcmp(o->meta->name, "xdg_toplevel") && !strcmp(op->reqname, "set_app_id") &&
	    op->nargs >= 1 && wa[0].s && wa[0].s[0]) {
		bool dup = false;
		for (int k = 0; k < x->n_client_app_ids[ci]; k++)
			if (!strcmp(x->client_app_ids[ci][k], wa[0].s))
				dup = true;
		if (!dup && x->n_client_app_ids[ci] < MAX_CLIENT_APPIDS)
			x->client_app_ids[ci][x->n_client_app_ids[ci]++] = strdup(wa[0].s);
		for (int k = 0; k < x->nfsurfs; k++)
			if (x->fsurfs[k].tl == o) {
				free(x->fsurfs[k].app_id);
				x->fsurfs[k].app_id = strdup(wa[0].s);
			}
	}
	if (!strcmp(o->meta->name, "xdg_toplevel") && op->nargs >= 1 && wa[0].s &&
	    (!strcmp(op->reqname, "set_app_id") || !strcmp(op->reqname, "set_title"))) {
		for (int k = 0; k < x->nfsurfs; k++) {
			if (x->fsurfs[k].tl != o)
				continue;
			char **f = op->reqname[4] == 'a' ? &x->fsurfs[k].k_app_id :
				   &x->fsurfs[k].k_title;
			free(*f);
			*f = xstrdup(wa[0].s);
		}
	}
	if (!strcmp(o->meta->name, "xdg_popup") && !strcmp(op->reqname, "grab"))
		x->kbd_grab = true;
	if (!strcmp(o->meta->name, "wl_shm_pool") && !strcmp(op->reqname, "create_buffer") &&
	    op->nargs >= 6) {
		uint32_t fmt = wa[5].u;
		int32_t bw = wa[2].i;
		if ((fmt == 0x36314752u || fmt == 0x36314742u) && (bw & 1))
			x->frame_bad_buf = true;
	}
	if (!strcmp(o->meta->name, "wl_surface")) {
		for (int k = 0; k < x->nfsurfs; k++) {
			if (x->fsurfs[k].surf != o)
				continue;
			if (!strcmp(op->reqname, "attach") && op->nargs >= 1) {
				x->fsurfs[k].pend_attach = true;
				x->fsurfs[k].pend_buf = wa[0].o != NULL;
			} else if (!strcmp(op->reqname, "damage") || !strcmp(op->reqname, "damage_buffer")) {
				x->fsurfs[k].pend_damage = true;
			} else if (!strcmp(op->reqname, "commit")) {
				if (x->fsurfs[k].pend_attach) {
					x->fsurfs[k].has_buf = x->fsurfs[k].pend_buf;
					x->fsurfs[k].pend_attach = false;
				}
				if (x->fsurfs[k].pend_cb) {
					int64_t now = now_ms();
					x->fsurfs[k].last_cb = x->fsurfs[k].pend_cb;
					x->fsurfs[k].last_damaged = x->fsurfs[k].pend_damage && x->fsurfs[k].has_buf;
					x->fsurfs[k].last_done = false;
					x->fsurfs[k].commit_op = x->cur_op;
					x->fsurfs[k].commit_ms = now;
					x->fsurfs[k].since_ctl_ms = x->last_ctl_ms ? (now - x->last_ctl_ms) : -1;
					x->fsurfs[k].pend_cb = NULL;
				}
				x->fsurfs[k].pend_damage = false;
			}
			break;
		}
	}
	if (!strcmp(o->meta->name, "ext_session_lock_manager_v1") ||
	    !strcmp(o->meta->name, "zwlr_layer_shell_v1") ||
	    !strcmp(o->meta->name, "zwp_input_method_manager_v2") ||
	    !strcmp(o->meta->name, "zwp_virtual_keyboard_manager_v1") ||
	    !strcmp(op->reqname, "get_popup"))
		x->focus_grab_proto = true;
	if (x->xcheck && !strncmp(op->reqname, "set_", 4)) {
		/* a Wayland selection: the WM takes it from the X11 owners */
		const char *in = o->meta->name;
		bool dc = !strcmp(in, "zwlr_data_control_device_v1") ||
			  !strcmp(in, "ext_data_control_device_v1");
		if ((dc || !strcmp(in, "wl_data_device")) && !strcmp(op->reqname, "set_selection"))
			x11_xfer_displace("CLIPBOARD");
		else if ((dc && !strcmp(op->reqname, "set_primary_selection")) ||
			 (!strcmp(in, "zwp_primary_selection_device_v1") &&
			  !strcmp(op->reqname, "set_selection")))
			x11_xfer_displace("PRIMARY");
	}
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
	if (!strcmp(o->meta->name, "zwp_virtual_keyboard_v1") && !strcmp(op->reqname, "keymap") &&
	    op->nargs >= 1) {
		o->vk_set = true;
		o->vk_fmt = wa[0].u;
		o->vk_req_tick = ++x->tick;
		o->vk_settled_tick = 0;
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
			for (int k = 0; k < n_arg_objs && no->ndeps < MAX_OBJ_DEPS; k++)
				no->deps[no->ndeps++] = arg_objs[k];
			if ((!strcmp(o->meta->name, "zwlr_output_configuration_v1") ||
			     !strcmp(o->meta->name, "wl_seat")) &&
			    no->ndeps < MAX_OBJ_DEPS)
				no->deps[no->ndeps++] = o;
			if (!strcmp(o->meta->name, "wl_seat") && o->have_seat_caps) {
				if ((!strcmp(op->reqname, "get_pointer") && !(o->seat_caps & 1u)) ||
				    (!strcmp(op->reqname, "get_keyboard") && !(o->seat_caps & 2u)) ||
				    (!strcmp(op->reqname, "get_touch") && !(o->seat_caps & 4u)))
					no->inert = true;
			}
			wl_proxy_add_dispatcher(np, dispatcher, x, no);
			name_obj(x, no, newname, true);
			if (!strcmp(o->meta->name, "zwp_virtual_keyboard_manager_v1") &&
			    !strcmp(op->reqname, "create_virtual_keyboard")) {
				x->nvk++;
				for (int k = 0; k < no->ndeps; k++)
					if (no->deps[k] && no->deps[k]->meta &&
					    !strcmp(no->deps[k]->meta->name, "wl_seat"))
						no->vk_gname = no->deps[k]->gname;
			}
			if (!strcmp(o->meta->name, "wl_compositor") &&
			    !strcmp(op->reqname, "create_surface")) {
				if (x->nfsurfs < MAX_FRAME_SURFS)
					x->fsurfs[x->nfsurfs++].surf = no;
				else
					x->fsurfs_full = true;
			} else if (!strcmp(o->meta->name, "xdg_wm_base") &&
				   !strcmp(op->reqname, "get_xdg_surface") && op->nargs >= 2 &&
				   wa[1].o) {
				struct obj *so = wl_proxy_get_user_data((struct wl_proxy *)wa[1].o);
				for (int k = 0; k < x->nfsurfs; k++)
					if (x->fsurfs[k].surf == so)
						x->fsurfs[k].xs = no;
			} else if (!strcmp(o->meta->name, "xdg_surface") &&
				   !strcmp(op->reqname, "get_toplevel")) {
				for (int k = 0; k < x->nfsurfs; k++)
					if (x->fsurfs[k].xs == o) {
						x->fsurfs[k].tl = no;
						x->fsurfs[k].role = 't';
					}
			} else if (!strcmp(o->meta->name, "xdg_surface") &&
				   !strcmp(op->reqname, "get_popup")) {
				struct obj *par = op->nargs >= 2 && wa[1].o ?
					wl_proxy_get_user_data((struct wl_proxy *)wa[1].o) : NULL;
				for (int k = 0; k < x->nfsurfs; k++)
					if (x->fsurfs[k].xs == o) {
						x->fsurfs[k].role = 'p';
						x->fsurfs[k].parent = par;
					}
			} else if ((!strcmp(o->meta->name, "wl_subcompositor") &&
				    !strcmp(op->reqname, "get_subsurface")) ||
				   (!strcmp(o->meta->name, "zwlr_layer_shell_v1") &&
				    !strcmp(op->reqname, "get_layer_surface")) ||
				   (!strcmp(o->meta->name, "ext_session_lock_v1") &&
				    !strcmp(op->reqname, "get_lock_surface"))) {
				/* the surface is the second arg, a subsurface's
				 * parent the third */
				struct obj *so = op->nargs >= 2 && wa[1].o ?
					wl_proxy_get_user_data((struct wl_proxy *)wa[1].o) : NULL;
				char role = op->reqname[4] == 's' ? 's' :
					    op->reqname[4] == 'l' && op->reqname[5] == 'a' ? 'l' : 'k';
				for (int k = 0; so && k < x->nfsurfs; k++) {
					if (x->fsurfs[k].surf != so)
						continue;
					x->fsurfs[k].role = role;
					if (role == 's' && op->nargs >= 3 && wa[2].o)
						x->fsurfs[k].parent = wl_proxy_get_user_data(
							(struct wl_proxy *)wa[2].o);
				}
			} else if (!strcmp(o->meta->name, "wl_surface") &&
				   !strcmp(op->reqname, "frame")) {
				for (int k = 0; k < x->nfsurfs; k++)
					if (x->fsurfs[k].surf == o)
						x->fsurfs[k].pend_cb = no;
			}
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
	x->kmap_off = true;
	x->focus_grab_proto = true;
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
			if (t->fdk == FD_SHM || t->fdk == FD_SHM_RO || t->fdk == FD_UDMABUF)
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
			const char *raw_newname = NULL;
			for (int k = 0; k < op->nargs; k++) {
				if (op->args[k].kind == A_NEWID && op->args[k].str) {
					raw_newname = op->args[k].str;
					break;
				}
			}
			const char *why;
			int fd = make_fd(x, t, mm && !strcmp(mm->name, "receive"), raw_newname, &why);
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
	x->kmap_off = true;
	x->c[ci].tainted = true;
	x->c[ci].n_enum_pend = 0;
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
	/* a client that wrote raw garbage is often desynced for good, and an
	 * uncommitted security-context listener may never accept: probe the
	 * compositor early instead of waiting the full 2 s */
	bool probe_early = cc->tainted || cc->sec_unaccepted;
	int probe_ms = cc->tainted ? TAINTED_PROBE_MS : SEC_CONNECT_MS;
	int r = do_sync(x, ci, probe_early ? probe_ms : ROUNDTRIP_TIMEOUT_MS);
	client_check(x, ci);
	if (r == 0)
		cc->sec_unaccepted = false;
	int alive = -2;
	if (r == 1 && probe_early && !cc->dead) {
		alive = compositor_alive(x, 500, true);
		if (alive != 1) {
			int rest = ROUNDTRIP_TIMEOUT_MS - (int)(now_ms() - t0);
			if (rest > 0 && !past_deadline(x)) {
				r = do_sync(x, ci, rest);
				client_check(x, ci);
				if (r == 0)
					cc->sec_unaccepted = false;
				alive = -2;
			}
		}
	}
	if (r == -2)
		return 2;
	if (r == 1) {
		/* a desynced stream (e.g. a truncated raw message) never answers
		 * our sync; if the compositor itself still answers a fresh
		 * connection, this client is just stuck: end it instead of
		 * burning the program's time budget on further roundtrips */
		if (alive == -2)
			alive = compositor_alive(x, 500, true);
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
	if (r == 0)
		kmap_check(x);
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
	x->c[op->client].send_hold = op->bang;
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

/* drain: from now on, slow readers (h:pipe_w_slow) read like the others,
 * and held send fds (`sendsize ... hold`) close once their bytes are sent */
static int op_drain(struct ctx *x)
{
	for (int i = 0; i < x->nxfer; i++) {
		x->xfer[i].hold = false;
		x->xfer[i].hold_eof = false;
	}
	xfer_pump(x);
	return 0;
}

/* mark NAME [cN]: roundtrip cN (or every live client) and print a marker on
 * stdout so an interactive caller can synchronize on it */
static int op_mark(struct ctx *x, const struct op *op)
{
	int rc = 0;
	if (op->client >= 0) {
		int ci = op->client;
		const char *st = client_state(x, ci);
		if (st) {
			add_skip(x, st);
			rc = 1;
		} else {
			int r = do_sync(x, ci, ROUNDTRIP_TIMEOUT_MS);
			client_check(x, ci);
			if (r == -2)
				rc = 2;
		}
	} else {
		for (int ci = 0; ci < MAX_CLIENTS; ci++) {
			if (!x->c[ci].connected || x->c[ci].dead)
				continue;
			int r = do_sync(x, ci, ROUNDTRIP_TIMEOUT_MS);
			client_check(x, ci);
			if (r == -2) {
				rc = 2;
				break;
			}
		}
	}
	if (rc == 0)
		kmap_check(x);
	fprintf(stdout, "wlfz-mark %s\n", op->name);
	fflush(stdout);
	return rc;
}

/* syncobj_signal TARGET POINT: signal a timeline point on an earlier h:syncobj */
static int op_syncobj_signal(struct ctx *x, const struct op *op)
{
	if (x->drm_fd < 0) {
		if (x->drm_failed || access(drm_render_dev_path(), R_OK | W_OK) != 0)
			add_skip(x, "no_drm");
		else
			add_skip(x, "unknown_syncobj");
		return 1;
	}
	int idx = -1;
	if (op->name) {
		for (int i = x->nsyncobjs - 1; i >= 0; i--) {
			if (x->syncobjs[i].name && !strcmp(x->syncobjs[i].name, op->name)) {
				idx = i;
				break;
			}
		}
	} else if (op->k >= 0 && op->k < x->nsyncobjs) {
		idx = op->k;
	}
	if (idx < 0) {
		add_skip(x, "unknown_syncobj");
		return 1;
	}
	uint32_t h = x->syncobjs[idx].handle;
	uint64_t pt = op->u64;
	struct drm_syncobj_timeline_array ta = {
		.handles = (uint64_t)(uintptr_t)&h,
		.points = (uint64_t)(uintptr_t)&pt,
		.count_handles = 1,
		.flags = 0,
	};
	if (ioctl(x->drm_fd, DRM_IOCTL_SYNCOBJ_TIMELINE_SIGNAL, &ta) < 0) {
		add_skip(x, "syncobj_error");
		return 1;
	}
	return 0;
}

static struct shm_fd_ent *find_shm_fd(struct ctx *x, const char *name)
{
	for (int i = 0; i < x->nshm_fds; i++)
		if (!strcmp(x->shm_fds[i].name, name))
			return &x->shm_fds[i];
	return NULL;
}

/* Write via pwrite() only (never mmap) so shrinking a named shm fd cannot
 * SIGBUS the client on its own mapping. */
static int pwrite_all(int fd, const void *buf, size_t len, off_t off)
{
	const uint8_t *p = buf;
	size_t done = 0;
	while (done < len) {
		ssize_t w = pwrite(fd, p + done, len - done, off + (off_t)done);
		if (w < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (w == 0)
			return -1;
		done += (size_t)w;
	}
	return 0;
}

static int pwrite_fill(int fd, off_t off, size_t len, uint8_t byte)
{
	uint8_t chunk[4096];
	memset(chunk, byte, sizeof chunk);
	size_t done = 0;
	while (done < len) {
		size_t n = len - done;
		if (n > sizeof chunk)
			n = sizeof chunk;
		if (pwrite_all(fd, chunk, n, off + (off_t)done) < 0)
			return -1;
		done += n;
	}
	return 0;
}

static int op_fd_shm(struct ctx *x, const struct op *op)
{
	uint32_t sz;
	if (op->bang) {
		keymap_init();
		if (!keymap_str) {
			add_skip(x, "no_keymap");
			return 1;
		}
		sz = (uint32_t)keymap_len;
	} else {
		sz = (uint32_t)op->u64;
	}
	if (x->shm_total + sz > MAX_SHM_TOTAL) {
		add_skip(x, "shm_limit");
		return 1;
	}
	struct shm_fd_ent *ent = find_shm_fd(x, op->name);
	if (!ent && x->nshm_fds >= MAX_SHM_FDS) {
		add_skip(x, "fd_limit");
		return 1;
	}
	int fd = memfd_create("wlfz-fd-shm", MFD_CLOEXEC);
	if (fd < 0) {
		add_skip(x, "fd_error");
		return 1;
	}
	if (ftruncate(fd, (off_t)sz) < 0) {
		close(fd);
		add_skip(x, "fd_error");
		return 1;
	}
	if (op->bang) {
		if (pwrite_all(fd, keymap_str, keymap_len, 0) < 0) {
			close(fd);
			add_skip(x, "fd_error");
			return 1;
		}
	} else if (op->k > 0 && sz > 0) {
		if (pwrite_fill(fd, 0, sz, (uint8_t)op->k) < 0) {
			close(fd);
			add_skip(x, "fd_error");
			return 1;
		}
	}
	if (ent) {
		if (ent->fd >= 0)
			close(ent->fd);
		ent->fd = fd;
		ent->size = sz;
	} else {
		x->shm_fds[x->nshm_fds].name = xstrdup(op->name);
		x->shm_fds[x->nshm_fds].fd = fd;
		x->shm_fds[x->nshm_fds].size = sz;
		x->nshm_fds++;
	}
	x->shm_total += sz;
	return 0;
}

static int op_fd_trunc(struct ctx *x, const struct op *op)
{
	struct shm_fd_ent *ent = find_shm_fd(x, op->name);
	if (!ent) {
		add_skip(x, "unknown_fd");
		return 1;
	}
	if (ent->fd < 0) {
		add_skip(x, "fd_closed");
		return 1;
	}
	uint32_t nsz = (uint32_t)op->u64;
	uint32_t grow = nsz > ent->size ? nsz - ent->size : 0;
	if (grow && x->shm_total + grow > MAX_SHM_TOTAL) {
		add_skip(x, "shm_limit");
		return 1;
	}
	if (ftruncate(ent->fd, (off_t)nsz) < 0) {
		add_skip(x, "fd_error");
		return 1;
	}
	x->shm_total += grow;
	ent->size = nsz;
	return 0;
}

static int op_fd_grow(struct ctx *x, const struct op *op)
{
	struct shm_fd_ent *ent = find_shm_fd(x, op->name);
	if (!ent) {
		add_skip(x, "unknown_fd");
		return 1;
	}
	if (ent->fd < 0) {
		add_skip(x, "fd_closed");
		return 1;
	}
	uint32_t nsz = (uint32_t)op->u64;
	if (nsz <= ent->size)
		return 0;
	uint32_t grow = nsz - ent->size;
	if (x->shm_total + grow > MAX_SHM_TOTAL) {
		add_skip(x, "shm_limit");
		return 1;
	}
	if (ftruncate(ent->fd, (off_t)nsz) < 0) {
		add_skip(x, "fd_error");
		return 1;
	}
	if (op->k > 0 && pwrite_fill(ent->fd, (off_t)ent->size, grow, (uint8_t)op->k) < 0) {
		add_skip(x, "fd_error");
		return 1;
	}
	x->shm_total += grow;
	ent->size = nsz;
	return 0;
}

static int op_fd_write(struct ctx *x, const struct op *op)
{
	struct shm_fd_ent *ent = find_shm_fd(x, op->name);
	if (!ent) {
		add_skip(x, "unknown_fd");
		return 1;
	}
	if (ent->fd < 0) {
		add_skip(x, "fd_closed");
		return 1;
	}
	uint64_t off = op->u64;
	size_t len = op->bytes ? op->nbytes : op->ver;
	uint64_t end = off + len;
	if (end > MAX_SHM_ONE) {
		add_skip(x, "shm_limit");
		return 1;
	}
	uint32_t grow = end > ent->size ? (uint32_t)(end - ent->size) : 0;
	if (grow && x->shm_total + grow > MAX_SHM_TOTAL) {
		add_skip(x, "shm_limit");
		return 1;
	}
	if (op->bytes) {
		if (pwrite_all(ent->fd, op->bytes, op->nbytes, (off_t)off) < 0) {
			add_skip(x, "fd_error");
			return 1;
		}
	} else if (len > 0) {
		if (pwrite_fill(ent->fd, (off_t)off, len, (uint8_t)op->k) < 0) {
			add_skip(x, "fd_error");
			return 1;
		}
	}
	if (grow) {
		x->shm_total += grow;
		ent->size = (uint32_t)end;
	}
	return 0;
}

static int op_fd_close(struct ctx *x, const struct op *op)
{
	struct shm_fd_ent *ent = find_shm_fd(x, op->name);
	if (!ent) {
		add_skip(x, "unknown_fd");
		return 1;
	}
	if (ent->fd < 0) {
		add_skip(x, "fd_closed");
		return 1;
	}
	close(ent->fd);
	ent->fd = -1;
	return 0;
}

/* shot: sync every client, then save what the output shows */
static int op_shot(struct ctx *x, const struct op *op)
{
	for (int ci = 0; ci < MAX_CLIENTS; ci++) {
		if (!x->c[ci].connected || x->c[ci].dead)
			continue;
		int r = do_sync(x, ci, ROUNDTRIP_TIMEOUT_MS);
		client_check(x, ci);
		if (r == -2)
			return 2;
	}
	const char *why = shot_save(op->k, op->path, x->deadline);
	if (why) {
		add_skip(x, why);
		return 1;
	}
	return 0;
}

/* xfercheck, at the end of the program, before X11 hangs up: let every
 * reader drain while the owners answer, then
 *   short: a reader got EOF before all of an owner's text, while that
 *          owner still owned the selection, answered in full and
 *          nothing had happened to its connection or windows;
 *   noeof: a reader has no EOF XFER_NOEOF_MS after the owner its data
 *          came from went away while owning the selection; a reader
 *          without data, after every owner went away and one of them,
 *          owning the selection, left a window manager's request
 *          unfinished (and the program doesn't write that pipe) */
static int64_t rp_gone(struct ctx *x, int i)
{
	const struct rpipe *r = &x->rp[i];
	bool intact;
	int64_t gone;
	if (r->owner >= 0)
		return x11_xfer_owner(r->owner, &intact, &gone) ? gone : -1;
	if (r->got || ino_has(x->wino, x->nwino, r->ino))
		return -1;
	return x11_xfer_all_gone();
}

static void xfer_check_live(struct ctx *x)
{
	for (int i = 0; i < x->nxfer; i++)
		x->xfer[i].hold = false;
	int64_t t0 = now_ms(), cap = t0 + XFER_LIVE_MS;
	for (;;) {
		xfer_pump(x);
		x11_xfer_pump(cap);
		xfer_pump(x);
		int64_t end = t0 + XFER_SETTLE_MS;
		bool open = false;
		for (int i = 0; i < x->nrp; i++) {
			if (x->rp[i].eof)
				continue;
			open = true;
			int64_t g = rp_gone(x, i);
			if (g >= 0 && g + XFER_NOEOF_MS + 20 > end)
				end = g + XFER_NOEOF_MS + 20;
		}
		if (end > cap)
			end = cap;
		if (!open || now_ms() >= end)
			break;
		struct timespec ts = {0, 5 * 1000000};
		nanosleep(&ts, NULL);
	}
	/* who owns what now, for noeof below and orphaned after */
	x11_xfer_refresh(now_ms() + 200);
	int64_t now = now_ms();
	for (int i = 0; i < x->nrp; i++) {
		const struct rpipe *r = &x->rp[i];
		if (r->eof && r->owner >= 0 && r->got < r->want && r->intact) {
			x->n_short++;
			trace("    xfercheck: pipe %d got %llu of owner %d's %u bytes\n", i,
			      (unsigned long long)r->got, r->owner, r->want);
		}
		int64_t g = r->eof || x->xfer_full ? -1 : rp_gone(x, i);
		trace("    xfercheck: pipe %d: %llu bytes%s, owner %d (%u bytes), gone %lld ms ago\n",
		      i, (unsigned long long)r->got, r->eof ? ", EOF" : "", r->owner, r->want,
		      g >= 0 ? (long long)(now - g) : -1LL);
		if (g >= 0 && now - g >= XFER_NOEOF_MS) {
			x->n_noeof++;
			trace("    xfercheck: pipe %d (%llu bytes) open %lld ms after its owner went\n",
			      i, (unsigned long long)r->got, (long long)(now - g));
		}
	}
}

/* how many fds of the compositor are the program's transfer pipes, or -1 */
static int comp_held(struct ctx *x)
{
	char path[64], ln[64];
	snprintf(path, sizeof path, "/proc/%ld/fd", (long)x->comp_pid);
	DIR *d = opendir(path);
	if (!d)
		return -1;
	int n = 0;
	x->n_fd_held_send = 0;
	struct dirent *e;
	while ((e = readdir(d))) {
		char fp[320];
		snprintf(fp, sizeof fp, "%s/%s", path, e->d_name);
		ssize_t l = readlink(fp, ln, sizeof ln - 1);
		unsigned long ino;
		if (l <= 0)
			continue;
		ln[l] = '\0';
		if (sscanf(ln, "pipe:[%lu]", &ino) == 1 && ino_has(x->ino, x->nino, (ino_t)ino)) {
			n++;
			x->n_fd_held_send += ino_has(x->wino, x->nwino, (ino_t)ino);
		}
	}
	closedir(d);
	return n;
}

/* xfercheck, once the program's clients (Wayland and X11) are gone:
 *   fd_leak_recv, fd_leak_send: the compositor still has one of the
 *              program's receive pipes, or of its sources' send pipes,
 *              open after XFER_POST_MS;
 *   xwin_leak: the X server has more transfer-sized windows (x11.c,
 *              x11_xfer_windows) than at the program's first X11
 *              connect, after XFER_POST_MS (not when the X server or
 *              its WM was killed: another server, other windows) */
static void xfer_check_post(struct ctx *x)
{
	int64_t end = now_ms() + XFER_POST_MS;
	if (x11_xfer_orphaned()) {
		x->xfer_skip = "orphaned";
		trace("    xfercheck: an X11 owner lost the selection with a request unfinished\n");
		return;
	}
	bool fd_wait = x->comp_pid > 0 && x->nino > 0;
	int base = x11_xfer_base();
	bool win_wait = base >= 0 && !x11_xfer_server_changed();
	x->xwin_base = base >= 0 ? base : -1;
	for (;;) {
		if (fd_wait) {
			x->n_fd_held = comp_held(x);
			fd_wait = x->n_fd_held > 0;
		}
		if (win_wait) {
			/* the last count the X server answered */
			int n = x11_xfer_windows(now_ms() + 300);
			if (n >= 0)
				x->xwin_end = n;
			win_wait = n < 0 || n > base;
		}
		if ((!fd_wait && !win_wait) || now_ms() >= end)
			break;
		struct timespec ts = {0, 25 * 1000000};
		nanosleep(&ts, NULL);
	}
	if (x->n_fd_held > 0)
		trace("    xfercheck: the compositor has %d transfer pipes open\n", x->n_fd_held);
	if (win_wait && x->xwin_end > base)
		trace("    xfercheck: %d transfer-sized X windows, %d before\n", x->xwin_end, base);
}

static void xfer_json(struct ctx *x, struct jbuf *b)
{
	jb_fmt(b, ", \"xfer\": {\"pipes\": %d, \"faults\": [", x->nrp);
	bool first = true;
#define XF(cond, name) do { if (cond) { jb_fmt(b, "%s\"%s\"", first ? "" : ", ", name); \
		first = false; } } while (0)
	bool xwin = x->xwin_base >= 0 && x->xwin_end > x->xwin_base && !x11_xfer_server_changed();
	XF(x->n_short, "short");
	XF(x->n_noeof, "noeof");
	XF(x->n_fd_held > x->n_fd_held_send, "fd_leak_recv");
	XF(x->n_fd_held_send > 0, "fd_leak_send");
	XF(xwin, "xwin_leak");
#undef XF
	jb_fmt(b, "], \"short\": %d, \"noeof\": %d, \"fd_held\": %d, \"fd_held_send\": %d, "
	       "\"xwin\": [%d, %d]", x->n_short, x->n_noeof, x->n_fd_held, x->n_fd_held_send,
	       x->xwin_base, x->xwin_end);
	if (x->xfer_skip) {
		jb_raw(b, ", \"skipped\": ");
		jb_cstr(b, x->xfer_skip);
	}
	jb_raw(b, "}");
}

static const char *op_names[] = {
	"connect", "disconnect", "bind", "req", "rawreq", "raw", "roundtrip", "dispatch", "ctl", "wait",
	"x11", "name", "sendsize", "drain", "xfercheck", "mark", "shot", "syncobj_signal",
	"fd_shm", "fd_trunc", "fd_grow", "fd_write", "fd_close",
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

static const char *obj_ev_str(const struct obj *o, const char *ev, int arg)
{
	if (!o->meta || !o->evs)
		return NULL;
	for (int i = 0; i < o->meta->nev; i++)
		if (!strcmp(o->meta->evs[i].name, ev))
			return o->evs[i] && o->evs[i]->sv[arg] ? o->evs[i]->s[arg] : NULL;
	return NULL;
}

/* a keyboard whose focus the kbd report can trust: live on a live,
 * untainted connection, made while the seat had a keyboard (KB_OK), of a
 * wl_seat that has the keyboard capability, whose global is still there
 * and that is seat0 (if it said its name; *unnamed is set if not) */
static bool kbd_usable(struct ctx *x, const struct obj *k, bool *unnamed)
{
	const struct client *c = &x->c[k->client];
	if (!k->alive || k->inert || !(k->kb & KB_OK) || k->gen != c->gen ||
	    !c->connected || c->dead || c->tainted)
		return false;
	const struct obj *seat = NULL;
	for (int i = 0; i < k->ndeps; i++)
		if (k->deps[i] && k->deps[i]->meta && !strcmp(k->deps[i]->meta->name, "wl_seat"))
			seat = k->deps[i];
	if (!seat || !seat->alive || seat->inert || !seat->have_seat_caps ||
	    !(seat->seat_caps & 2u))
		return false;
	for (int i = 0; i < c->nglobals; i++)
		if (c->globals[i].name == seat->gname && c->globals[i].removed)
			return false;
	const char *nm = obj_ev_str(seat, "name", 0);
	if (!nm && unnamed)
		*unnamed = true;
	return !nm || !strcmp(nm, "seat0");
}

static int fsurf_find(struct ctx *x, const struct obj *s, bool by_xs)
{
	for (int k = 0; s && k < x->nfsurfs; k++)
		if ((by_xs ? x->fsurfs[k].xs : x->fsurfs[k].surf) == s)
			return k;
	return -1;
}

/* the surface a popup or subsurface (chain) is on, or -1 */
static int fsurf_root(struct ctx *x, int k)
{
	for (int depth = 0; k >= 0 && depth < 16; depth++) {
		char r = x->fsurfs[k].role;
		if (r == 'p')
			k = fsurf_find(x, x->fsurfs[k].parent, true);
		else if (r == 's')
			k = fsurf_find(x, x->fsurfs[k].parent, false);
		else
			return k;
	}
	return -1;
}

static void kbd_surf_json(struct ctx *x, struct jbuf *b, int ci, int k, const char *role)
{
	jb_fmt(b, "{\"client\": \"c%d\", \"role\": \"%s\"", ci, role);
	if (k >= 0 && role[0] == 't') {
		jb_raw(b, ", \"app_id\": ");
		jb_cstr(b, x->fsurfs[k].k_app_id);
		jb_raw(b, ", \"title\": ");
		jb_cstr(b, x->fsurfs[k].k_title);
	}
	jb_raw(b, "}");
}

/* the kbd report: which surfaces (as their toplevel) the usable keyboards
 * of each connection hold, and every live toplevel's app_id and title;
 * unnamed: a usable keyboard's wl_seat sent no name (v1), so with several
 * seats it may be another seat's */
static void kbd_json(struct ctx *x, struct jbuf *b)
{
	unsigned mask = 0;
	bool unnamed = false;
	for (int i = 0; i < x->nobjs; i++) {
		struct obj *o = x->objs[i];
		if (o->meta && !strcmp(o->meta->name, "wl_keyboard") && kbd_usable(x, o, &unnamed))
			mask |= 1u << o->client;
	}
	jb_fmt(b, ", \"kbd\": {\"pid\": %d, \"stable\": %s, \"grab\": %s, \"full\": %s, "
	       "\"unnamed\": %s, \"clients\": [", (int)getpid(),
	       x->kbd_stable ? "true" : "false", x->kbd_grab ? "true" : "false",
	       x->fsurfs_full ? "true" : "false", unnamed ? "true" : "false");
	bool first = true;
	for (int ci = 0; ci < MAX_CLIENTS; ci++)
		if (mask & (1u << ci)) {
			jb_fmt(b, "%s\"c%d\"", first ? "" : ", ", ci);
			first = false;
		}
	jb_raw(b, "], \"held\": [");
	/* one entry per connection and held surface (or role, when it is
	 * not one we know) */
	struct { int ci; int k; const char *role; } seen[16];
	int nseen = 0;
	first = true;
	for (int i = 0; i < x->nobjs; i++) {
		struct obj *o = x->objs[i];
		if (!o->meta || strcmp(o->meta->name, "wl_keyboard") || !kbd_usable(x, o, NULL) ||
		    !o->kfocus || !o->kfocus->alive)
			continue;
		int k = fsurf_root(x, fsurf_find(x, o->kfocus, false));
		const char *role = "unknown";
		if (k >= 0) {
			struct obj *tl = x->fsurfs[k].tl;
			char r = x->fsurfs[k].role;
			role = r == 't' && tl && tl->alive ? "toplevel" : r == 'l' ? "layer" :
			       r == 'k' ? "lock" : "other";
		}
		bool dup = false;
		for (int j = 0; j < nseen; j++)
			if (seen[j].ci == o->client && seen[j].k == k && !strcmp(seen[j].role, role))
				dup = true;
		if (dup || nseen == (int)(sizeof seen / sizeof seen[0]))
			continue;
		seen[nseen].ci = o->client;
		seen[nseen].k = k;
		seen[nseen++].role = role;
		if (!first)
			jb_raw(b, ", ");
		first = false;
		kbd_surf_json(x, b, o->client, k, role);
	}
	jb_raw(b, "], \"toplevels\": [");
	first = true;
	for (int k = 0; k < x->nfsurfs; k++) {
		struct obj *so = x->fsurfs[k].surf, *tl = x->fsurfs[k].tl;
		/* a tainted connection's toplevels may have changed by raw
		 * requests: left out, so their views match nothing */
		if (x->fsurfs[k].role != 't' || !so || !so->alive || !tl || !tl->alive ||
		    tl->gen != x->c[tl->client].gen || !x->c[tl->client].connected ||
		    x->c[tl->client].dead || x->c[tl->client].tainted)
			continue;
		if (!first)
			jb_raw(b, ", ");
		first = false;
		kbd_surf_json(x, b, tl->client, k, "toplevel");
	}
	jb_raw(b, "]}");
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
	if (x->kbdj.s)
		jb_raw(&b, x->kbdj.s);
	if (x->nvk)
		jb_fmt(&b, ", \"keymap\": {\"vks\": %d, \"raw\": %s, \"final\": %s, "
		       "\"judged\": %d, \"stale\": [%s]}",
		       x->nvk, x->kmap_off ? "true" : "false", x->kmap_final ? "true" : "false",
		       x->kmap_judged,
		       x->kmap_stale.s ? x->kmap_stale.s : "");
	if (x->o->checkpoint) {
		bool has_aids = false;
		for (int ci = 0; ci < MAX_CLIENTS; ci++)
			if (x->n_client_app_ids[ci] > 0)
				has_aids = true;
		if (x->focus_hit_mask || has_aids) {
			jb_raw(&b, ", \"focus\": {\"probe_clients\": [");
			bool f0 = true;
			for (int ci = 0; ci < MAX_CLIENTS; ci++)
				if (x->focus_hit_mask & (1u << ci)) {
					jb_fmt(&b, "%s\"c%d\"", f0 ? "" : ", ", ci);
					f0 = false;
				}
			jb_raw(&b, "], \"app_ids\": {");
			bool f1 = true;
			for (int ci = 0; ci < MAX_CLIENTS; ci++) {
				if (!x->n_client_app_ids[ci])
					continue;
				jb_fmt(&b, "%s\"c%d\": [", f1 ? "" : ", ", ci);
				f1 = false;
				for (int k = 0; k < x->n_client_app_ids[ci]; k++) {
					if (k)
						jb_raw(&b, ", ");
					jb_str(&b, x->client_app_ids[ci][k],
					       strlen(x->client_app_ids[ci][k]));
				}
				jb_raw(&b, "]");
			}
			jb_fmt(&b, "}, \"grab_proto\": %s}",
			       x->focus_grab_proto ? "true" : "false");
		}
		bool has_fr = false;
		for (int k = 0; k < x->nfsurfs; k++)
			if (x->fsurfs[k].live_at_cp)
				has_fr = true;
		if (has_fr) {
			jb_raw(&b, ", \"frames\": [");
			bool ff = true;
			for (int k = 0; k < x->nfsurfs; k++) {
				struct obj *so = x->fsurfs[k].surf;
				if (!so || !x->fsurfs[k].live_at_cp || !x->fsurfs[k].app_id)
					continue;
				jb_fmt(&b, "%s{\"client\": \"c%d\", \"app_id\": ",
				       ff ? "" : ", ", so->client);
				ff = false;
				jb_str(&b, x->fsurfs[k].app_id, strlen(x->fsurfs[k].app_id));
				jb_fmt(&b, ", \"done\": %s, \"commit_op\": %d, \"since_ctl_ms\": %lld}",
				       x->fsurfs[k].last_done ? "true" : "false",
				       x->fsurfs[k].commit_op,
				       (long long)x->fsurfs[k].since_ctl_ms);
			}
			jb_fmt(&b, "], \"frame_bad_buf\": %s",
			       x->frame_bad_buf ? "true" : "false");
		}
	}
	if (x->n_enum_acc > 0) {
		jb_raw(&b, ", \"enum_accepted\": [");
		for (int k = 0; k < x->n_enum_acc; k++) {
			const struct enum_hit *h = &x->enum_acc[k];
			if (k)
				jb_raw(&b, ", ");
			jb_raw(&b, "{\"iface\": ");
			jb_cstr(&b, h->iface);
			jb_raw(&b, ", \"request\": ");
			jb_cstr(&b, h->req);
			jb_raw(&b, ", \"arg\": ");
			jb_cstr(&b, h->arg);
			jb_fmt(&b, ", \"value\": %u, \"version\": %u, \"op_index\": %d}",
			       h->value, h->version, h->op_index);
		}
		jb_raw(&b, "]");
	} else {
		jb_raw(&b, ", \"enum_accepted\": []");
	}
	jb_raw(&b, ", \"server_objs\": [");
	for (int k = 0; k < x->nsrv_names; k++) {
		if (k)
			jb_raw(&b, ", ");
		jb_cstr(&b, x->srv_names[k]);
	}
	jb_raw(&b, "]");
	if (x->xcheck)
		xfer_json(x, &b);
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
	if (x->o->interactive) {
		fputs("wlfz-result ", stdout);
		fputs(b.s, stdout);
		fflush(stdout);
	}
	if (g_trace)
		fprintf(stderr, "result: %s", b.s);
	jb_free(&b);
}

/* the caller's time to check, not counted against the program */
#define CHECKPOINT_MS 30000

static void checkpoint_wait(char *cmd_out, size_t cmd_cap)
{
	static const char line[] = "wlfz-checkpoint\n";
	if (cmd_out && cmd_cap)
		cmd_out[0] = '\0';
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
			ssize_t n = read(STDIN_FILENO, buf, sizeof buf - 1);
			if (n > 0 && cmd_out && cmd_cap) {
				size_t copy = (size_t)n < cmd_cap - 1 ? (size_t)n : cmd_cap - 1;
				memcpy(cmd_out, buf, copy);
				cmd_out[copy] = '\0';
			}
		}
	}
	alarm(left ? left : 1);
}

static struct ctx *ctx_create(const struct program *p, const struct run_opts *ro)
{
	struct ctx *x = xcalloc(1, sizeof *x);
	x->p = p;
	x->o = ro;
	x->drm_fd = -1;
	x->start = now_ms();
	x->deadline = x->start + PROGRAM_TIMEOUT_MS;
	x->enum_no_allowlist = getenv("WLFZ_ENUM_NO_ALLOWLIST") != NULL;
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
	for (int i = 0; i < p->nops; i++)
		if (p->ops[i].kind == OP_XFERCHECK)
			x->xcheck = true;
	if (x->xcheck) {
		x11_xfer_enable();
		x->xwin_base = x->xwin_end = -1;
	}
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
	return x;
}

/* returns true if execution should stop (fatal / timeout / connect_failed) */
static bool exec_op(struct ctx *x, const struct op *op, int idx)
{
	x->cur_op = idx;
	if (past_deadline(x))
		return true;
	x->degraded_cur = false;
	trace("[%d] line %d: %s%s\n", idx, op->line, op_names[op->kind],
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
	case OP_CTL: r = op_ctl(x, op); x->last_ctl_ms = now_ms(); break;
	case OP_WAIT: r = op_wait(x, op); break;
	case OP_X11: r = op_x11(x, op); break;
	case OP_NAME: r = op_name(x, op); break;
	case OP_SENDSIZE: r = op_sendsize(x, op); break;
	case OP_DRAIN: r = op_drain(x); break;
	case OP_XFERCHECK:
		if (!x->xcheck) {
			x->xcheck = true;
			x11_xfer_enable();
			x->xwin_base = x->xwin_end = -1;
		}
		r = 0;
		break;
	case OP_MARK: r = op_mark(x, op); break;
	case OP_SHOT: r = op_shot(x, op); break;
	case OP_SYNCOBJ_SIGNAL: r = op_syncobj_signal(x, op); break;
	case OP_FD_SHM: r = op_fd_shm(x, op); break;
	case OP_FD_TRUNC: r = op_fd_trunc(x, op); break;
	case OP_FD_GROW: r = op_fd_grow(x, op); break;
	case OP_FD_WRITE: r = op_fd_write(x, op); break;
	case OP_FD_CLOSE: r = op_fd_close(x, op); break;
	}
	if (r != 1 && !x->connect_failed)
		x->ops_executed++;
	if (r == 0 && (op->kind == OP_CTL || op->kind == OP_ROUNDTRIP) &&
	    ++x->nsync % x->cp_stride == 0)
		state_checkpoint(x, idx);
	if (x->degraded_cur && r != 1)
		jb_fmt(&x->degraded, "%s%d", x->ndegraded++ ? ", " : "", idx);
	return r == 2 || x->connect_failed || x->timed_out;
}

static int ctx_finish(struct ctx *x, const struct program *p, const struct run_opts *ro)
{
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
		if (x->timed_out) {
			x->cur_op = p->nops;
		} else {
			/* before the checkpoint: the caller's probes there may
			 * change the seat's keyboard */
			kmap_check(x);
			x->kmap_final = true;
			state_checkpoint(x, p->nops);
		}
	}
	/* --checkpoint: with every window of the program still mapped and the
	 * server synced, let the caller look at the compositor's state before
	 * we hang up: write a line to stdout and wait for any input on stdin
	 * (or EOF, or CHECKPOINT_MS) */
	if (ro->checkpoint && !ro->interactive && !x->timed_out && !x->connect_failed) {
		char cp_cmd[32] = "";
		checkpoint_wait(cp_cmd, sizeof cp_cmd);
		if (strchr(cp_cmd, 'k')) {
			/* the caller has read the compositor's focus: sync, and
			 * report which surfaces the keyboards hold. Unstable if
			 * an enter or leave came after the last sync (the
			 * compositor moved the focus around the caller's read) */
			uint64_t kev = x->kbd_events;
			int64_t saved_dl = x->deadline;
			int64_t end = now_ms() + 250;
			bool synced = true;
			if (end > x->deadline)
				x->deadline = end;
			for (int ci = 0; ci < MAX_CLIENTS; ci++) {
				if (!x->c[ci].connected || x->c[ci].dead)
					continue;
				if (do_sync(x, ci, 200) != 0)
					synced = false;
				client_check(x, ci);
			}
			x->deadline = saved_dl;
			x->kbd_stable = synced && x->kbd_events == kev;
			jb_init(&x->kbdj);
			kbd_json(x, &x->kbdj);
		}
		if (strchr(cp_cmd, 'p')) {
			x->focus_probing = true;
			int64_t saved_dl = x->deadline;
			int64_t end = now_ms() + 150;
			if (end > x->deadline)
				x->deadline = end;
			for (int pass = 0; pass < 2 && now_ms() < end; pass++) {
				for (int ci = 0; ci < MAX_CLIENTS; ci++) {
					if (!x->c[ci].connected || x->c[ci].dead)
						continue;
					do_sync(x, ci, 80);
					client_check(x, ci);
				}
				if (x->focus_hit_mask)
					break;
				struct timespec ts = {0, 15000000};
				nanosleep(&ts, NULL);
			}
			x->deadline = saved_dl;
			x->focus_probing = false;
		}
		if (strchr(cp_cmd, 'f')) {
			/* wait up to 350 ms for pending frame callbacks on live damaged surfaces */
			int64_t saved_dl = x->deadline;
			int64_t end = now_ms() + 350;
			if (end > x->deadline)
				x->deadline = end;
			for (;;) {
				bool pending = false;
				for (int k = 0; k < x->nfsurfs; k++) {
					struct obj *so = x->fsurfs[k].surf;
					if (!so || !so->alive || !x->c[so->client].connected ||
					    x->c[so->client].dead)
						continue;
					if (x->fsurfs[k].last_cb && x->fsurfs[k].last_damaged &&
					    x->fsurfs[k].has_buf && !x->fsurfs[k].last_done) {
						pending = true;
						break;
					}
				}
				if (!pending || now_ms() >= end)
					break;
				for (int ci = 0; ci < MAX_CLIENTS; ci++) {
					if (!x->c[ci].connected || x->c[ci].dead)
						continue;
					read_events(x, ci, 20);
					client_check(x, ci);
				}
			}
			x->deadline = saved_dl;
		}
		for (int k = 0; k < x->nfsurfs; k++) {
			struct obj *so = x->fsurfs[k].surf;
			if (so && so->alive && x->c[so->client].connected &&
			    !x->c[so->client].dead && x->fsurfs[k].last_cb &&
			    x->fsurfs[k].last_damaged && x->fsurfs[k].has_buf &&
			    x->fsurfs[k].app_id)
				x->fsurfs[k].live_at_cp = true;
		}
	}
	/* a slow program (many waits/timeouts) is not a compositor hang: if a
	 * fresh connection still gets a sync reply, report timeout but exit 0 */
	if (x->timed_out && compositor_alive(x, 1000, false) == 1)
		x->responsive = true;
	/* xfercheck: readers drain while the X11 owners still answer; the
	 * watchdog gets the checks' time on top */
	x11_set_op(p->nops);
	bool xcheck = x->xcheck;
	if (xcheck && (x->timed_out || x->connect_failed)) {
		x->xfer_skip = "timeout";
		xcheck = false;
	} else if (xcheck && (x->xfer_full || x11_xfer_full())) {
		/* more pipes or owners than followed */
		x->xfer_skip = "full";
		xcheck = false;
	} else if (xcheck && now_ms() - x->start > XFER_LATE_MS) {
		x->xfer_skip = "late";
		xcheck = false;
	}
	if (xcheck) {
		alarm((XFER_LIVE_MS + XFER_POST_MS) / 1000 + 3);
		xfer_check_live(x);
	}
	/* X connections: a bounded final sync, then hang up */
	x11_program_end(now_ms() + (x->timed_out ? 100 : 500));
	xfer_close_all(x);
	for (int ci = 0; ci < MAX_CLIENTS; ci++)
		teardown_client(x, ci);
	if (xcheck)
		xfer_check_post(x);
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
	for (int i = 0; i < x->nsyncobjs; i++) {
		if (x->drm_fd >= 0) {
			struct drm_syncobj_destroy des = { .handle = x->syncobjs[i].handle };
			ioctl(x->drm_fd, DRM_IOCTL_SYNCOBJ_DESTROY, &des);
		}
		free(x->syncobjs[i].name);
	}
	for (int i = 0; i < x->nshm_fds; i++) {
		if (x->shm_fds[i].fd >= 0)
			close(x->shm_fds[i].fd);
		free(x->shm_fds[i].name);
	}
	if (x->drm_fd >= 0)
		close(x->drm_fd);
	target_program_end();
	jb_free(&x->skipped);
	jb_free(&x->degraded);
	jb_free(&x->perrs);
	jb_free(&x->cdead);
	jb_free(&x->ctlfail);
	jb_free(&x->lockleak);
	jb_free(&x->kbdj);
	jb_free(&x->kmap_stale);
	for (int i = 0; i < x->nsrv_names; i++)
		free(x->srv_names[i]);
	free(x->srv_names);
	for (int ci = 0; ci < MAX_CLIENTS; ci++)
		for (int k = 0; k < x->n_client_app_ids[ci]; k++)
			free(x->client_app_ids[ci][k]);
	for (int k = 0; k < x->nfsurfs; k++) {
		free(x->fsurfs[k].app_id);
		free(x->fsurfs[k].k_app_id);
		free(x->fsurfs[k].k_title);
	}
	free(x);
	return rc;
}

int run_program(const struct program *p, const struct run_opts *ro)
{
	struct ctx *x = ctx_create(p, ro);
	alarm(PROGRAM_TIMEOUT_MS / 1000 + 2);
	trace("=== program %s (%d ops)\n", p->path, p->nops);
	state_checkpoint(x, -1);
	for (int i = 0; i < p->nops && !p->error; i++) {
		if (exec_op(x, &p->ops[i], i))
			break;
	}
	return ctx_finish(x, p, ro);
}

struct inbuf {
	char *buf;
	size_t len, cap;
	bool eof;
};

/* Return 1 with a NUL-terminated line in *line_out (caller frees), or 0 on EOF.
 * Drains any already-buffered lines before polling; while idle on stdin, also
 * polls live Wayland connections so asynchronous events stream to stdout. */
static int interactive_read_line(struct ctx *x, struct inbuf *ib, char **line_out)
{
	for (;;) {
		char *nl = ib->len ? memchr(ib->buf, '\n', ib->len) : NULL;
		if (nl || (ib->eof && ib->len > 0)) {
			size_t n = nl ? (size_t)(nl - ib->buf) : ib->len;
			size_t take = n;
			if (take > 0 && ib->buf[take - 1] == '\r')
				take--;
			char *s = xcalloc(take + 1, 1);
			memcpy(s, ib->buf, take);
			size_t drop = nl ? n + 1 : ib->len;
			memmove(ib->buf, ib->buf + drop, ib->len - drop);
			ib->len -= drop;
			*line_out = s;
			return 1;
		}
		if (ib->eof)
			return 0;

		/* Like checkpoint_wait: disable the per-op watchdog while waiting on stdin. */
		alarm(0);
		struct pollfd pfds[1 + MAX_CLIENTS + MAX_XFER_FDS];
		int slot_ci[1 + MAX_CLIENTS];
		int npfds = 0;
		pfds[npfds].fd = STDIN_FILENO;
		pfds[npfds].events = POLLIN;
		slot_ci[npfds++] = -1;

		for (int ci = 0; ci < MAX_CLIENTS; ci++) {
			struct client *c = &x->c[ci];
			if (!c->connected || c->dead || c->tainted)
				continue;
			log_client = c;
			int guard = 0;
			bool ok = true;
			while (wl_display_prepare_read(c->d) != 0) {
				if (wl_display_dispatch_pending(c->d) < 0) {
					client_check(x, ci);
					ok = false;
					break;
				}
				if (++guard > 1000) {
					ok = false;
					break;
				}
			}
			if (ok) {
				pfds[npfds].fd = c->fd;
				pfds[npfds].events = POLLIN;
				slot_ci[npfds++] = ci;
			}
		}
		int nwl = npfds;
		xfer_pump(x);
		for (int i = 0; i < x->nxfer; i++) {
			struct xfer *f = &x->xfer[i];
			if (f->hold || f->left == 0)
				continue;
			pfds[npfds].fd = f->fd;
			pfds[npfds].events = f->left > 0 ? POLLOUT : POLLIN;
			npfds++;
		}

		int pr;
		do
			pr = poll(pfds, npfds, -1);
		while (pr < 0 && errno == EINTR);

		for (int k = 1; k < nwl; k++) {
			int ci = slot_ci[k];
			struct client *c = &x->c[ci];
			log_client = c;
			if (pr > 0 && (pfds[k].revents & (POLLIN | POLLHUP | POLLERR))) {
				peek_error(x, ci);
				wl_display_read_events(c->d);
				wl_display_dispatch_pending(c->d);
				client_check(x, ci);
				xfer_pump(x);
			} else {
				wl_display_cancel_read(c->d);
			}
		}
		bool xfer_ready = false;
		for (int k = nwl; k < npfds; k++) {
			if (pr > 0 && pfds[k].revents)
				xfer_ready = true;
		}
		if (xfer_ready)
			xfer_pump(x);
		if (pr < 0) {
			ib->eof = true;
			continue;
		}
		if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
			if (ib->cap - ib->len < 4096) {
				size_t ncap = ib->cap ? ib->cap * 2 : 8192;
				char *nb = realloc(ib->buf, ncap);
				if (!nb) {
					fprintf(stderr, "wlfz-client: out of memory\n");
					exit(EXIT_INTERNAL);
				}
				ib->buf = nb;
				ib->cap = ncap;
			}
			ssize_t n = read(STDIN_FILENO, ib->buf + ib->len, ib->cap - ib->len);
			if (n > 0)
				ib->len += (size_t)n;
			else if (n == 0 || errno != EINTR)
				ib->eof = true;
		}
	}
}

int run_interactive(const struct run_opts *ro)
{
	struct program p = {.path = "<stdin>"};
	struct ctx *x = ctx_create(&p, ro);
	struct inbuf ib = {0};
	int lineno = 0;
	trace("=== interactive session\n");
	state_checkpoint(x, -1);

	char *line = NULL;
	while (interactive_read_line(x, &ib, &line)) {
		lineno++;
		struct op op;
		bool empty = false;
		char err[256] = "";
		if (parse_op_line(line, lineno, &op, &empty, err, sizeof err)) {
			fprintf(stderr, "wlfz-client: <stdin>: parse error: %s\n", err);
			fprintf(stdout, "wlfz-parse-error %d %s\n", lineno, err);
			fflush(stdout);
			if (!p.error)
				p.error = xstrdup(err);
			free(line);
			continue;
		}
		free(line);
		if (empty)
			continue;
		x->deadline = now_ms() + PROGRAM_TIMEOUT_MS;
		alarm(PROGRAM_TIMEOUT_MS / 1000 + 2);
		bool stop = exec_op(x, &op, p.nops);
		p.nops++;
		free_op(&op);
		alarm(0);
		if (stop)
			break;
	}
	free(ib.buf);
	x->deadline = now_ms() + PROGRAM_TIMEOUT_MS;
	alarm(PROGRAM_TIMEOUT_MS / 1000 + 2);
	int rc = ctx_finish(x, &p, ro);
	if (rc == EXIT_OK && p.error)
		rc = EXIT_PARSE;
	free(p.error);
	return rc;
}

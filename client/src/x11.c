/* The `x11` op of wlfz-client: a small X11 client (libxcb) that creates,
 * maps, configures and destroys windows, sets and deletes properties,
 * sends client messages and plays with selections, so that a program can
 * drive an X window manager (wlroots' XWM in sway) through Xwayland.
 * Syntax: client/README.md, "X11 ops". libc + libxcb only: wlfz2c.py
 * inlines this file into C reproducers. Without WLFZ_X11 (no libxcb at
 * build time) every op is skipped as x11_unsupported. */
#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "x11.h"

#ifndef WLFZ_X11

void x11_program_begin(void) {}
void x11_program_end(int64_t deadline_ms) { (void)deadline_ms; }
bool x11_used(void) { return false; }
void x11_result_json(char *buf, size_t size) { if (size) snprintf(buf, size, "null"); }
void x11_set_op(int op_index) { (void)op_index; }
void x11_set_trace(bool on) { (void)on; }
void x11_xfer_enable(void) {}
void x11_xfer_pump(int64_t deadline_ms) { (void)deadline_ms; }
bool x11_xfer_owner(int id, bool *intact, int64_t *gone_ms)
{
	(void)id; (void)intact; (void)gone_ms;
	return false;
}
int64_t x11_xfer_all_gone(void) { return -1; }
bool x11_xfer_orphaned(void) { return false; }
bool x11_xfer_full(void) { return false; }
void x11_xfer_refresh(int64_t deadline_ms) { (void)deadline_ms; }
bool x11_xfer_server_changed(void) { return false; }
int x11_xfer_base(void) { return -1; }
int x11_xfer_windows(int64_t deadline_ms) { (void)deadline_ms; return -1; }
void x11_xfer_displace(const char *sel) { (void)sel; }
enum x11_result x11_exec(const char *cmd, size_t len, int64_t deadline_ms, const char **why)
{
	(void)cmd; (void)len; (void)deadline_ms;
	*why = "x11_unsupported";
	return X11_SKIPPED;
}

#else

#include <dirent.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <xcb/xcb.h>
#include <xcb/xcbext.h>     /* xcb_poll_for_reply */
#include <xcb/shape.h>
#include <xcb/xfixes.h>

#define X11_MAX_CONN 4
#define X11_MAX_WIN 256
#define X11_MAX_ATOMS 512
#define X11_MAX_TOK 64
#define X11_MAX_PROP (64u * 1024)
#define X11_MAX_KEYS 64
#define X11_MAX_READS 32
#define X11_CONNECT_WM_MS 1000
#define X11_NAME_MAX 32
#define X11_MAX_LOG 512
#define X11_LOG_LEN 192
/* wlroots restarts an Xwayland that dies only if it lived more than 5 s
 * (whole seconds of time(): 6 s of age always count as more than 5) */
#define X11_SERVER_MIN_AGE_MS 6100

struct x11_conn {
	xcb_connection_t *c;
	xcb_window_t root;
	bool used, dead;
	unsigned gen;   /* bumped when the slot is freed */
	xcb_font_t cursor_font;
	bool shape_checked, shape_ok;
	uint8_t shape_event;    /* shape first_event + XCB_SHAPE_NOTIFY */
	bool xfixes_checked, xfixes_ok;
};

struct x11_win {
	char name[X11_NAME_MAX];
	int conn;
	unsigned gen;   /* the connection's gen when it created the window */
	xcb_window_t xid;
};

struct x11_atom {
	char *name;
	xcb_atom_t atom;
};

struct x11_key {
	char name[96];
	unsigned n;
};

/* `selown X SEL W data=N [incr] [stall=K|exit=K]`: X answers
 * SelectionRequests for SEL on W with N bytes of text (see x11_answer);
 * stall=K / exit=K: it stops answering text requests after K chunks of
 * an INCR transfer (K=0: before answering), as a hung owner does, or
 * then closes its connection, as one that exits or crashes does */
#define X11_MAX_SELOWN 8
#define X11_MAX_INCR 8
#define X11_SEL_MAX (1u << 20)
#define X11_SEL_STOP_MAX 64
/* chunk of an INCR transfer, and the size above which `incr` uses one */
#define X11_INCR_CHUNK 65536u
struct x11_selown {
	int conn;
	xcb_window_t win;
	xcb_atom_t sel;
	uint32_t size;
	bool incr;
	int stall, exit;        /* chunks before stopping, or -1 */
	int owner;              /* x11g.owners index, or -1 */
};

/* an INCR transfer we're sending: the next chunk goes when the requestor
 * deletes the property */
struct x11_incr {
	int conn;
	xcb_window_t req;
	xcb_atom_t prop, type;
	uint32_t left, off;
	bool done;              /* the final zero-length chunk is out */
	int chunks;             /* stall/exit: chunks to send before stopping, or -1 */
	bool exit, stalled;
	bool xwm;               /* the requestor is not a window of the program */
	int owner;
	uint32_t size;
};

/* `xfercheck` (x11_xfer_*): every selown to a window of the program, for
 * the data transfer checks: whether it still owns the selection (its
 * window may be destroyed, by it or with another client's parent), when
 * it went away (its connection closed) and the
 * window manager's requests (the requestor is not a window of the
 * program: Xwayland's XWM) it has not finished answering */
#define X11_MAX_OWNERS 16
/* the header of an owner's text when the program has `xfercheck`:
 * "wlfz-xsel owner=NN size=NNNNNNN\n", in place of its first bytes */
#define X11_SEL_HDR 32
struct x11_owner {
	int conn;
	unsigned gen;
	xcb_window_t win;
	xcb_atom_t sel;
	uint32_t size;
	bool data;              /* data=N: it answers */
	bool stops;             /* stall= or exit= */
	bool owned;             /* nothing has taken the selection since */
	bool gone, gone_owned;  /* went away (while it owned the selection) */
	int64_t gone_ms;
	bool disturbed;         /* a window of its connection was destroyed */
	int unfinished;
};

/* `dndtarget X W|none [accept=0|1] [action=copy|move|ask|private|none] [finish=0|1]`:
 * W sets XdndAware v5 and X answers XdndEnter/XdndPosition with XdndStatus and
 * XdndDrop with ConvertSelection on XdndSelection, then XdndFinished */
#define X11_MAX_DND 8
#define X11_MAX_SHAPE_RECTS 32
enum x11_dnd_action {
	X11_DND_NONE = 0,
	X11_DND_COPY,
	X11_DND_MOVE,
	X11_DND_ASK,
	X11_DND_PRIVATE,
};
struct x11_dndtarget {
	int conn;
	xcb_window_t win;
	bool accept;
	enum x11_dnd_action action;
	bool finish;
	xcb_window_t src;
	xcb_atom_t target;
	xcb_atom_t prop;
	bool waiting_sel;
	bool incr;
};

/* what getprop / getgeom read, by "WIN.ATOM" / "WIN.geometry" */
struct x11_read {
	char key[80];
	char val[200];
};

static struct {
	bool used;
	struct x11_conn conn[X11_MAX_CONN];
	struct x11_win win[X11_MAX_WIN];
	int nwin;
	struct x11_atom atoms[X11_MAX_ATOMS];
	int natoms;
	struct x11_key keys[X11_MAX_KEYS];
	int nkeys;
	struct x11_read reads[X11_MAX_READS];
	int nreads;
	unsigned errors, events;
	unsigned dead_mask, connected_mask, no_wm_mask;
	/* `x11 log X`: connections whose events are logged, the log */
	unsigned log_mask;
	bool logged;
	int nlog, log_dropped;
	char log[X11_MAX_LOG][X11_LOG_LEN];
	/* killserver / killwm: done, skipped as too young, server back */
	unsigned kill_server, kill_wm, kill_young, kill_back, kill_client;
	struct x11_selown selown[X11_MAX_SELOWN];
	int nselown;
	struct x11_incr incr[X11_MAX_INCR];
	int nincr;
	/* selection answers: SelectionNotify sent with data / refused,
	 * bytes sent (also as INCR chunks) */
	unsigned sel_answered, sel_refused;
	uint64_t sel_bytes;
	bool answered;          /* requests went out in x11_record: flush */
	/* stall= / exit=: owners that stopped, connections to close */
	unsigned sel_stalled, sel_exited, exit_mask;
	/* xfercheck */
	bool xcheck, owners_full;
	struct x11_owner owners[X11_MAX_OWNERS];
	int nowners;
	int xwin_base;          /* transfer-sized windows at the first connect, or -1 */
	/* dndtarget */
	struct x11_dndtarget dnd[X11_MAX_DND];
	int ndnd;
	unsigned dnd_enter, dnd_position, dnd_status, dnd_drop, dnd_finished;
} x11g;

static int x11_op;              /* x11_set_op */
static bool x11_trace;          /* x11_set_trace */

void x11_set_op(int op_index)
{
	x11_op = op_index;
}

void x11_set_trace(bool on)
{
	x11_trace = on;
}

static int64_t x11_now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* ---- results ---- */

/* client and server data printed into the JSON result: only safe bytes */
static void x11_safe(char *s)
{
	for (; *s; s++)
		if (!isalnum((unsigned char)*s) && !strchr("_:#.,=+- ", *s))
			*s = '?';
}

/* the n-th read of the same thing is recorded as KEY.n */
static void x11_note_read(const char *key, const char *val)
{
	char k[sizeof x11g.reads[0].key];
	for (int n = 1;; n++) {
		if (n == 1)
			snprintf(k, sizeof k, "%s", key);
		else
			snprintf(k, sizeof k, "%.70s.%d", key, n % 1000);
		x11_safe(k);
		int i;
		for (i = 0; i < x11g.nreads; i++)
			if (!strcmp(x11g.reads[i].key, k))
				break;
		if (i == x11g.nreads)
			break;
	}
	if (x11g.nreads == X11_MAX_READS)
		return;
	int i = x11g.nreads++;
	snprintf(x11g.reads[i].key, sizeof x11g.reads[i].key, "%s", k);
	snprintf(x11g.reads[i].val, sizeof x11g.reads[i].val, "%s", val);
	x11_safe(x11g.reads[i].val);
}

static void x11_count(const char *raw)
{
	char key[sizeof x11g.keys[0].name];
	snprintf(key, sizeof key, "%s", raw);
	for (char *d = key; *d; d++)
		if (!isalnum((unsigned char)*d) && !strchr("_:#.-", *d))
			*d = '?';
	for (int i = 0; i < x11g.nkeys; i++)
		if (!strcmp(x11g.keys[i].name, key)) {
			x11g.keys[i].n++;
			return;
		}
	if (x11g.nkeys == X11_MAX_KEYS)
		return;
	/* atom names are client data: the key is kept safe to print in JSON */
	snprintf(x11g.keys[x11g.nkeys].name, sizeof x11g.keys[0].name, "%s", key);
	x11g.keys[x11g.nkeys++].n = 1;
}

static const char *const x11_error_names[] = {
	"Success", "BadRequest", "BadValue", "BadWindow", "BadPixmap", "BadAtom",
	"BadCursor", "BadFont", "BadMatch", "BadDrawable", "BadAccess", "BadAlloc",
	"BadColor", "BadGC", "BadIDChoice", "BadName", "BadLength", "BadImplementation",
};

static const char *const x11_event_names[] = {
	[2] = "KeyPress", "KeyRelease", "ButtonPress", "ButtonRelease", "MotionNotify",
	"EnterNotify", "LeaveNotify", "FocusIn", "FocusOut", "KeymapNotify", "Expose",
	"GraphicsExposure", "NoExposure", "VisibilityNotify", "CreateNotify",
	"DestroyNotify", "UnmapNotify", "MapNotify", "MapRequest", "ReparentNotify",
	"ConfigureNotify", "ConfigureRequest", "GravityNotify", "ResizeRequest",
	"CirculateNotify", "CirculateRequest", "PropertyNotify", "SelectionClear",
	"SelectionRequest", "SelectionNotify", "ColormapNotify", "ClientMessage",
	"MappingNotify",
};

/* `x11 log`: one line per event or error read on a logged connection,
 * "OP CONN WHAT ...", into the result and (with --trace) to stderr */
static void x11_log(int ci, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void x11_log(int ci, const char *fmt, ...)
{
	if (!(x11g.log_mask & (1u << ci)))
		return;
	char line[X11_LOG_LEN];
	int o = snprintf(line, sizeof line, "%d x%d ", x11_op, ci);
	if (o < 0 || (size_t)o >= sizeof line)
		return;
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(line + o, sizeof line - o, fmt, ap);
	va_end(ap);
	x11_safe(line);
	if (x11_trace)
		fprintf(stderr, "  [xev x%d] %s\n", ci, line + o);
	if (x11g.nlog == X11_MAX_LOG) {
		x11g.log_dropped++;
		return;
	}
	memcpy(x11g.log[x11g.nlog++], line, strlen(line) + 1);
}

/* a window in the log: the program's name for it, root, none or other
 * (never an XID, so that logs compare across runs) */
static const char *x11_label(int ci, xcb_window_t w)
{
	if (w == XCB_WINDOW_NONE)
		return "none";
	if (w == x11g.conn[ci].root)
		return "root";
	for (int i = x11g.nwin - 1; i >= 0; i--)
		if (x11g.win[i].xid == w)
			return x11g.win[i].name;
	return "other";
}

static void x11_note_error(int ci, const xcb_generic_error_t *e)
{
	char k[96];
	x11g.errors++;
	if (e->error_code < sizeof x11_error_names / sizeof x11_error_names[0])
		snprintf(k, sizeof k, "Error:%s", x11_error_names[e->error_code]);
	else
		snprintf(k, sizeof k, "Error:%u", e->error_code);
	x11_count(k);
	x11_log(ci, "Error %s major=%u minor=%u", k + 6, e->major_code, e->minor_code);
}

/* the owners of connection ci went away: the connection closed */
static void x11_owners_gone(int ci)
{
	for (int i = 0; i < x11g.nowners; i++) {
		struct x11_owner *o = &x11g.owners[i];
		if (o->conn != ci || o->gen != x11g.conn[ci].gen || o->gone)
			continue;
		o->gone = true;
		o->gone_owned = o->owned;
		o->gone_ms = x11_now_ms();
	}
}

/* connection ci destroyed its window w: its owners are disturbed, and
 * an owner of w lost the selection (the X server gives it to None) while
 * its client lives on and may still answer, as after `selown none` */
static void x11_owners_destroyed(int ci, xcb_window_t w)
{
	for (int i = 0; i < x11g.nowners; i++) {
		struct x11_owner *o = &x11g.owners[i];
		if (o->gone)
			continue;
		if (o->conn == ci && o->gen == x11g.conn[ci].gen)
			o->disturbed = true;
		if (o->win == w) {
			o->owned = false;
			o->disturbed = true;
		}
	}
}

static void x11_mark_dead(int ci)
{
	struct x11_conn *c = &x11g.conn[ci];
	if (!c->dead)
		x11g.dead_mask |= 1u << ci;
	c->dead = true;
	x11_owners_gone(ci);
}

static void x11_dnd_drop(int ci, xcb_window_t w)
{
	for (int i = 0; i < x11g.ndnd; i++) {
		struct x11_dndtarget *dt = &x11g.dnd[i];
		if ((ci < 0 || dt->conn == ci) && (w == XCB_WINDOW_NONE || dt->win == w))
			x11g.dnd[i--] = x11g.dnd[--x11g.ndnd];
	}
}

/* close connection ci and free its slot */
static void x11_free_conn(int ci)
{
	struct x11_conn *c = &x11g.conn[ci];
	x11_owners_gone(ci);
	x11_dnd_drop(ci, XCB_WINDOW_NONE);
	xcb_disconnect(c->c);
	c->c = NULL;
	c->used = c->dead = false;
	c->cursor_font = XCB_NONE;
	c->shape_checked = c->shape_ok = false;
	c->shape_event = 0;
	c->xfixes_checked = c->xfixes_ok = false;
	c->gen++;
	x11g.log_mask &= ~(1u << ci);
}

/* ---- waiting ---- */

/* 0: reply (or error) arrived, -1: connection died, -2: deadline
 * (callers add -3: an X error came instead of the reply) */
static int x11_wait_reply(int ci, unsigned int seq, int64_t deadline, void **reply)
{
	struct x11_conn *c = &x11g.conn[ci];
	*reply = NULL;
	xcb_flush(c->c);
	for (;;) {
		xcb_generic_error_t *err = NULL;
		void *r = NULL;
		if (xcb_poll_for_reply(c->c, seq, &r, &err)) {
			if (err) {
				x11_note_error(ci, err);
				free(err);
			}
			/* neither: the connection is gone (as after the
			 * server's KillClient), not a reply */
			if (!r && !err && xcb_connection_has_error(c->c)) {
				x11_mark_dead(ci);
				return -1;
			}
			*reply = r;
			return 0;
		}
		if (xcb_connection_has_error(c->c)) {
			x11_mark_dead(ci);
			return -1;
		}
		int64_t rem = deadline - x11_now_ms();
		if (rem <= 0)
			return -2;
		struct pollfd pfd = {.fd = xcb_get_file_descriptor(c->c), .events = POLLIN};
		poll(&pfd, 1, rem > 50 ? 50 : (int)rem);
	}
}

static int x11_roundtrip(int ci, int64_t deadline)
{
	xcb_get_input_focus_cookie_t ck = xcb_get_input_focus(x11g.conn[ci].c);
	void *r;
	int rc = x11_wait_reply(ci, ck.sequence, deadline, &r);
	free(r);
	return rc;
}

/* ---- atoms ---- */

static int x11_atom(int ci, const char *name, size_t len, int64_t deadline, xcb_atom_t *out)
{
	if (len == 4 && !memcmp(name, "None", 4)) {
		*out = XCB_ATOM_NONE;
		return 0;
	}
	for (int i = 0; i < x11g.natoms; i++)
		if (strlen(x11g.atoms[i].name) == len && !memcmp(x11g.atoms[i].name, name, len)) {
			*out = x11g.atoms[i].atom;
			return 0;
		}
	xcb_intern_atom_cookie_t ck = xcb_intern_atom(x11g.conn[ci].c, 0, (uint16_t)len, name);
	xcb_intern_atom_reply_t *r;
	int rc = x11_wait_reply(ci, ck.sequence, deadline, (void **)&r);
	if (rc)
		return rc;
	if (!r)
		return -3;      /* an X error instead of a reply */
	*out = r->atom;
	free(r);
	if (x11g.natoms < X11_MAX_ATOMS) {
		x11g.atoms[x11g.natoms].name = strndup(name, len);
		x11g.atoms[x11g.natoms++].atom = *out;
	}
	return 0;
}

static void x11_atom_name(int ci, xcb_atom_t a, int64_t deadline, char *out, size_t size)
{
	for (int i = 0; i < x11g.natoms; i++)
		if (x11g.atoms[i].atom == a) {
			snprintf(out, size, "%s", x11g.atoms[i].name);
			return;
		}
	snprintf(out, size, "#%u", a);
	if (a == XCB_ATOM_NONE)
		return;
	xcb_get_atom_name_cookie_t ck = xcb_get_atom_name(x11g.conn[ci].c, a);
	xcb_get_atom_name_reply_t *r;
	if (x11_wait_reply(ci, ck.sequence, deadline, (void **)&r) || !r)
		return;
	int n = xcb_get_atom_name_name_length(r);
	char *name = strndup(xcb_get_atom_name_name(r), n);
	free(r);
	if (!name)
		return;
	snprintf(out, size, "%s", name);
	if (x11g.natoms < X11_MAX_ATOMS) {
		x11g.atoms[x11g.natoms].name = name;
		x11g.atoms[x11g.natoms++].atom = a;
	} else {
		free(name);
	}
}

/* ---- events ---- */

static const char *const x11_details[] = {
	"ancestor", "virtual", "inferior", "nonlinear", "nonlinear_virtual", "pointer",
	"pointer_root", "none",
};
static const char *const x11_modes[] = {"normal", "grab", "ungrab", "while_grabbed"};

static const char *x11_detail(uint8_t d)
{
	return d < 8 ? x11_details[d] : "?";
}

static const char *x11_mode(uint8_t m)
{
	return m < 4 ? x11_modes[m] : "?";
}

/* the log line of an event: its subject window and the fields a test can
 * assert on; no timestamps or XIDs, which differ between runs. k is the
 * name x11_record counted it under. */
static void x11_log_event(int ci, xcb_generic_event_t *ev, const char *k, int64_t deadline)
{
	uint8_t t = ev->response_type & 0x7f;
	const char *sent = ev->response_type & 0x80 ? " sent" : "";
	char a[40], b[40], c[40];
	if (x11g.conn[ci].shape_event && t == x11g.conn[ci].shape_event) {
		xcb_shape_notify_event_t *e = (xcb_shape_notify_event_t *)ev;
		const char *sk = e->shape_kind == XCB_SHAPE_SK_BOUNDING ? "bounding" :
				 e->shape_kind == XCB_SHAPE_SK_CLIP ? "clip" :
				 e->shape_kind == XCB_SHAPE_SK_INPUT ? "input" : "?";
		x11_log(ci, "ShapeNotify %s kind=%s shaped=%u x=%d y=%d w=%u h=%u%s",
			x11_label(ci, e->affected_window), sk, e->shaped,
			e->extents_x, e->extents_y, e->extents_width, e->extents_height, sent);
		return;
	}
	switch (t) {
	case XCB_KEY_PRESS:
	case XCB_KEY_RELEASE: {
		xcb_key_press_event_t *e = (xcb_key_press_event_t *)ev;
		x11_log(ci, "%s %s key=%u state=%u%s", k, x11_label(ci, e->event), e->detail,
			e->state, sent);
		return;
	}
	case XCB_BUTTON_PRESS:
	case XCB_BUTTON_RELEASE: {
		xcb_button_press_event_t *e = (xcb_button_press_event_t *)ev;
		x11_log(ci, "%s %s button=%u x=%d y=%d state=%u%s", k, x11_label(ci, e->event),
			e->detail, e->event_x, e->event_y, e->state, sent);
		return;
	}
	case XCB_MOTION_NOTIFY: {
		xcb_motion_notify_event_t *e = (xcb_motion_notify_event_t *)ev;
		x11_log(ci, "%s %s x=%d y=%d state=%u%s", k, x11_label(ci, e->event), e->event_x,
			e->event_y, e->state, sent);
		return;
	}
	case XCB_ENTER_NOTIFY:
	case XCB_LEAVE_NOTIFY: {
		xcb_enter_notify_event_t *e = (xcb_enter_notify_event_t *)ev;
		x11_log(ci, "%s %s detail=%s mode=%s%s", k, x11_label(ci, e->event),
			x11_detail(e->detail), x11_mode(e->mode), sent);
		return;
	}
	case XCB_FOCUS_IN:
	case XCB_FOCUS_OUT: {
		xcb_focus_in_event_t *e = (xcb_focus_in_event_t *)ev;
		x11_log(ci, "%s %s detail=%s mode=%s%s", k, x11_label(ci, e->event),
			x11_detail(e->detail), x11_mode(e->mode), sent);
		return;
	}
	case XCB_MAP_NOTIFY: {
		xcb_map_notify_event_t *e = (xcb_map_notify_event_t *)ev;
		x11_log(ci, "%s %s or=%u%s", k, x11_label(ci, e->window), e->override_redirect, sent);
		return;
	}
	case XCB_UNMAP_NOTIFY: {
		xcb_unmap_notify_event_t *e = (xcb_unmap_notify_event_t *)ev;
		x11_log(ci, "%s %s%s", k, x11_label(ci, e->window), sent);
		return;
	}
	case XCB_DESTROY_NOTIFY: {
		xcb_destroy_notify_event_t *e = (xcb_destroy_notify_event_t *)ev;
		x11_log(ci, "%s %s%s", k, x11_label(ci, e->window), sent);
		return;
	}
	case XCB_REPARENT_NOTIFY: {
		xcb_reparent_notify_event_t *e = (xcb_reparent_notify_event_t *)ev;
		x11_log(ci, "%s %s parent=%s x=%d y=%d%s", k, x11_label(ci, e->window),
			x11_label(ci, e->parent), e->x, e->y, sent);
		return;
	}
	case XCB_CONFIGURE_NOTIFY: {
		xcb_configure_notify_event_t *e = (xcb_configure_notify_event_t *)ev;
		x11_log(ci, "%s %s x=%d y=%d w=%u h=%u bw=%u or=%u%s", k, x11_label(ci, e->window),
			e->x, e->y, e->width, e->height, e->border_width, e->override_redirect, sent);
		return;
	}
	case XCB_PROPERTY_NOTIFY: {
		xcb_property_notify_event_t *e = (xcb_property_notify_event_t *)ev;
		x11_atom_name(ci, e->atom, deadline, a, sizeof a);
		x11_log(ci, "%s %s %s %s%s", k, x11_label(ci, e->window), a,
			e->state == XCB_PROPERTY_DELETE ? "deleted" : "new", sent);
		return;
	}
	case XCB_SELECTION_CLEAR: {
		xcb_selection_clear_event_t *e = (xcb_selection_clear_event_t *)ev;
		x11_atom_name(ci, e->selection, deadline, a, sizeof a);
		x11_log(ci, "%s %s %s%s", k, x11_label(ci, e->owner), a, sent);
		return;
	}
	case XCB_SELECTION_REQUEST: {
		xcb_selection_request_event_t *e = (xcb_selection_request_event_t *)ev;
		x11_atom_name(ci, e->selection, deadline, a, sizeof a);
		x11_atom_name(ci, e->target, deadline, b, sizeof b);
		x11_log(ci, "%s %s %s %s%s", k, x11_label(ci, e->owner), a, b, sent);
		return;
	}
	case XCB_SELECTION_NOTIFY: {
		xcb_selection_notify_event_t *e = (xcb_selection_notify_event_t *)ev;
		x11_atom_name(ci, e->selection, deadline, a, sizeof a);
		x11_atom_name(ci, e->target, deadline, b, sizeof b);
		x11_atom_name(ci, e->property, deadline, c, sizeof c);
		x11_log(ci, "%s %s %s %s %s%s", k, x11_label(ci, e->requestor), a, b, c, sent);
		return;
	}
	case XCB_CLIENT_MESSAGE: {
		/* k is ClientMessage:TYPE[:PROTOCOL]; the data words carry
		 * timestamps (WM_TAKE_FOCUS, _NET_WM_PING), so only the format */
		xcb_client_message_event_t *e = (xcb_client_message_event_t *)ev;
		char m[96];
		snprintf(m, sizeof m, "%s", k + strlen("ClientMessage:"));
		for (char *p = m; *p; p++)
			if (*p == ':')
				*p = ' ';
		x11_log(ci, "ClientMessage %s %s fmt=%u%s", x11_label(ci, e->window), m, e->format,
			sent);
		return;
	}
	case XCB_MAPPING_NOTIFY: {
		xcb_mapping_notify_event_t *e = (xcb_mapping_notify_event_t *)ev;
		x11_log(ci, "%s request=%u%s", k, e->request, sent);
		return;
	}
	default: {
		/* the rest: the name and the subject window, at offset 4
		 * (Expose, VisibilityNotify, ...) or 8 (after the event or
		 * parent window: CreateNotify, MapRequest, ...) */
		int off = 0;
		if (t == XCB_EXPOSE || t == XCB_GRAPHICS_EXPOSURE || t == XCB_NO_EXPOSURE ||
		    t == XCB_VISIBILITY_NOTIFY || t == XCB_RESIZE_REQUEST || t == XCB_COLORMAP_NOTIFY)
			off = 4;
		else if (t == XCB_CREATE_NOTIFY || t == XCB_MAP_REQUEST || t == XCB_CONFIGURE_REQUEST ||
			 t == XCB_GRAVITY_NOTIFY || t == XCB_CIRCULATE_NOTIFY || t == XCB_CIRCULATE_REQUEST)
			off = 8;
		if (off) {
			xcb_window_t w;
			memcpy(&w, (uint8_t *)ev + off, 4);
			x11_log(ci, "%s %s%s", k, x11_label(ci, w), sent);
		} else {
			x11_log(ci, "%s%s", k, sent);
		}
	}
	}
}

static const char x11_sel_text[] = "wlfz x11 selection 0123456789 \xc3\xa9\n";

/* bytes [off, off + n) of the text an owner sends; with `xfercheck`,
 * owner (>= 0) and size give it a header for the reader's checks */
static void x11_sel_fill(uint8_t *b, uint32_t off, uint32_t n, int owner, uint32_t size)
{
	size_t tl = sizeof x11_sel_text - 1;
	for (uint32_t i = 0; i < n; i++)
		b[i] = (uint8_t)x11_sel_text[(off + i) % tl];
	if (x11g.xcheck && owner >= 0 && size >= X11_SEL_HDR && off < X11_SEL_HDR) {
		/* owner < X11_MAX_OWNERS, size <= X11_SEL_MAX: 32 bytes */
		char h[64];
		snprintf(h, sizeof h, "wlfz-xsel owner=%02d size=%07u\n", owner % 100,
			 (unsigned)(size % 10000000u));
		for (uint32_t i = 0; i < n && off + i < X11_SEL_HDR; i++)
			b[i] = (uint8_t)h[off + i];
	}
}

static void x11_sel_put(xcb_connection_t *c, xcb_window_t w, xcb_atom_t prop, xcb_atom_t type,
			uint32_t off, uint32_t n, int owner, uint32_t size)
{
	uint8_t *b = malloc(n ? n : 1);
	if (!b)
		return;
	x11_sel_fill(b, off, n, owner, size);
	xcb_change_property(c, XCB_PROP_MODE_REPLACE, w, prop, type, 8, n, b);
	free(b);
	x11g.sel_bytes += n;
}

static xcb_atom_t x11_atom_q(int ci, const char *name, int64_t deadline)
{
	xcb_atom_t a = XCB_ATOM_NONE;
	if (x11_atom(ci, name, strlen(name), deadline, &a))
		return XCB_ATOM_NONE;
	return a;
}

/* whether xid is a window of the program */
static bool x11_ours(xcb_window_t xid)
{
	for (int i = 0; i < x11g.nwin; i++)
		if (x11g.win[i].xid == xid)
			return true;
	return false;
}

/* a selection owner's reply to a SelectionRequest, as toolkits do: TARGETS
 * lists the text targets, TIMESTAMP is the time of ownership (0: we took it
 * at CurrentTime), a text target gets the text (as INCR when it is larger
 * than a chunk and the owner was set up with `incr`), anything else is
 * refused with property None. An owner with stall=0 / exit=0 does not
 * answer a text request: it hangs, or exits (x11_drain closes it). */
static void x11_answer(int ci, const xcb_selection_request_event_t *e, const struct x11_selown *so,
		       int64_t deadline)
{
	xcb_connection_t *c = x11g.conn[ci].c;
	static const char *const text[] = {"UTF8_STRING", "STRING", "TEXT", "text/plain;charset=utf-8",
					   "text/plain"};
	xcb_atom_t targets = x11_atom_q(ci, "TARGETS", deadline);
	xcb_atom_t ts = x11_atom_q(ci, "TIMESTAMP", deadline);
	xcb_atom_t prop = e->property != XCB_ATOM_NONE ? e->property : e->target;
	xcb_atom_t tl[2 + sizeof text / sizeof text[0]];
	int nt = 0;
	tl[nt++] = targets;
	tl[nt++] = ts;
	int is_text = -1;
	for (size_t i = 0; i < sizeof text / sizeof text[0]; i++) {
		tl[nt] = x11_atom_q(ci, text[i], deadline);
		if (tl[nt] != XCB_ATOM_NONE && tl[nt] == e->target)
			is_text = (int)i;
		nt++;
	}
	bool ok = true;
	if (e->target == targets && targets != XCB_ATOM_NONE) {
		xcb_change_property(c, XCB_PROP_MODE_REPLACE, e->requestor, prop, XCB_ATOM_ATOM, 32,
				    nt, tl);
	} else if (e->target == ts && ts != XCB_ATOM_NONE) {
		uint32_t zero = 0;
		xcb_change_property(c, XCB_PROP_MODE_REPLACE, e->requestor, prop, XCB_ATOM_INTEGER, 32,
				    1, &zero);
	} else if (is_text >= 0) {
		/* TEXT is answered as UTF8_STRING; the others as themselves */
		xcb_atom_t type = is_text == 2 ? tl[2] : e->target;
		bool xwm = !x11_ours(e->requestor);
		struct x11_owner *ow = so->owner >= 0 ? &x11g.owners[so->owner] : NULL;
		if (so->stall == 0 || so->exit == 0) {
			if (so->exit == 0)
				x11g.exit_mask |= 1u << ci;
			else
				x11g.sel_stalled++;
			if (ow && xwm)
				ow->unfinished++;
			return;
		}
		if (so->incr && so->size > X11_INCR_CHUNK && x11g.nincr < X11_MAX_INCR) {
			xcb_atom_t ia = x11_atom_q(ci, "INCR", deadline);
			uint32_t len = so->size;
			uint32_t mask = XCB_EVENT_MASK_PROPERTY_CHANGE;
			xcb_change_window_attributes(c, e->requestor, XCB_CW_EVENT_MASK, &mask);
			xcb_change_property(c, XCB_PROP_MODE_REPLACE, e->requestor, prop, ia, 32, 1, &len);
			x11g.incr[x11g.nincr++] = (struct x11_incr){
				.conn = ci, .req = e->requestor, .prop = prop, .type = type,
				.left = so->size, .size = so->size, .owner = so->owner, .xwm = xwm,
				.chunks = so->stall >= 0 ? so->stall : so->exit, .exit = so->exit >= 0};
			if (ow && xwm)
				ow->unfinished++;
		} else {
			x11_sel_put(c, e->requestor, prop, type, 0, so->size, so->owner, so->size);
		}
	} else {
		ok = false;
	}
	xcb_selection_notify_event_t n = {
		.response_type = XCB_SELECTION_NOTIFY, .time = e->time, .requestor = e->requestor,
		.selection = e->selection, .target = e->target,
		.property = ok ? prop : XCB_ATOM_NONE,
	};
	xcb_send_event(c, 0, e->requestor, XCB_EVENT_MASK_NO_EVENT, (const char *)&n);
	if (ok)
		x11g.sel_answered++;
	else
		x11g.sel_refused++;
	x11g.answered = true;
}

/* the requestor deleted an INCR property: the next chunk, then an empty
 * one to end the transfer */
static void x11_incr_next(int ci, const xcb_property_notify_event_t *e)
{
	for (int i = 0; i < x11g.nincr; i++) {
		struct x11_incr *t = &x11g.incr[i];
		if (t->conn != ci || t->req != e->window || t->prop != e->atom)
			continue;
		if (t->done) {
			x11g.incr[i] = x11g.incr[--x11g.nincr];
			return;
		}
		if (t->chunks == 0) {
			/* stall= / exit=: no more chunks */
			if (t->exit)
				x11g.exit_mask |= 1u << ci;
			else if (!t->stalled)
				x11g.sel_stalled++;
			t->stalled = true;
			return;
		}
		if (t->chunks > 0)
			t->chunks--;
		uint32_t n = t->left < X11_INCR_CHUNK ? t->left : X11_INCR_CHUNK;
		x11_sel_put(x11g.conn[ci].c, t->req, t->prop, t->type, t->off, n, t->owner, t->size);
		t->off += n;
		t->left -= n;
		t->done = n == 0;
		if (t->done && t->xwm && t->owner >= 0)
			x11g.owners[t->owner].unfinished--;
		x11g.answered = true;
		return;
	}
}

static void x11_selown_drop(int ci, xcb_window_t w, xcb_atom_t sel)
{
	for (int i = 0; i < x11g.nselown; i++) {
		struct x11_selown *so = &x11g.selown[i];
		if (so->conn == ci && so->sel == sel && (w == XCB_WINDOW_NONE || so->win == w))
			x11g.selown[i--] = x11g.selown[--x11g.nselown];
	}
}

/* selection owners answer what they're asked while events are read */
static void x11_serve(int ci, xcb_generic_event_t *ev, int64_t deadline)
{
	uint8_t t = ev->response_type & 0x7f;
	if (t == XCB_SELECTION_REQUEST) {
		xcb_selection_request_event_t *e = (xcb_selection_request_event_t *)ev;
		for (int i = 0; i < x11g.nselown; i++) {
			struct x11_selown *so = &x11g.selown[i];
			if (so->conn == ci && so->win == e->owner && so->sel == e->selection) {
				x11_answer(ci, e, so, deadline);
				return;
			}
		}
	} else if (t == XCB_SELECTION_CLEAR) {
		xcb_selection_clear_event_t *e = (xcb_selection_clear_event_t *)ev;
		x11_selown_drop(ci, e->owner, e->selection);
		for (int i = 0; i < x11g.nowners; i++) {
			struct x11_owner *o = &x11g.owners[i];
			if (o->conn == ci && o->gen == x11g.conn[ci].gen && o->win == e->owner &&
			    o->sel == e->selection)
				o->owned = false;
		}
	} else if (t == XCB_PROPERTY_NOTIFY) {
		xcb_property_notify_event_t *e = (xcb_property_notify_event_t *)ev;
		if (e->state == XCB_PROPERTY_DELETE && x11g.nincr)
			x11_incr_next(ci, e);
	}
}

static xcb_atom_t x11_dnd_action_atom(int ci, enum x11_dnd_action act, int64_t deadline)
{
	switch (act) {
	case X11_DND_COPY:    return x11_atom_q(ci, "XdndActionCopy", deadline);
	case X11_DND_MOVE:    return x11_atom_q(ci, "XdndActionMove", deadline);
	case X11_DND_ASK:     return x11_atom_q(ci, "XdndActionAsk", deadline);
	case X11_DND_PRIVATE: return x11_atom_q(ci, "XdndActionPrivate", deadline);
	default:              return XCB_ATOM_NONE;
	}
}

static void x11_dnd_send_status(int ci, struct x11_dndtarget *dt, int64_t deadline)
{
	if (dt->src == XCB_WINDOW_NONE)
		return;
	xcb_atom_t status = x11_atom_q(ci, "XdndStatus", deadline);
	if (status == XCB_ATOM_NONE)
		return;
	xcb_client_message_event_t m;
	memset(&m, 0, sizeof m);
	m.response_type = XCB_CLIENT_MESSAGE;
	m.format = 32;
	m.window = dt->src;
	m.type = status;
	m.data.data32[0] = dt->win;
	m.data.data32[1] = dt->accept ? 1u : 0u;
	m.data.data32[4] = x11_dnd_action_atom(ci, dt->action, deadline);
	xcb_send_event(x11g.conn[ci].c, 0, dt->src, XCB_EVENT_MASK_NO_EVENT, (const char *)&m);
	x11g.dnd_status++;
	x11g.answered = true;
}

static void x11_dnd_send_finished(int ci, struct x11_dndtarget *dt, int64_t deadline)
{
	if (!dt->finish || dt->src == XCB_WINDOW_NONE)
		return;
	xcb_atom_t fin = x11_atom_q(ci, "XdndFinished", deadline);
	if (fin == XCB_ATOM_NONE)
		return;
	xcb_client_message_event_t m;
	memset(&m, 0, sizeof m);
	m.response_type = XCB_CLIENT_MESSAGE;
	m.format = 32;
	m.window = dt->src;
	m.type = fin;
	m.data.data32[0] = dt->win;
	m.data.data32[1] = dt->accept ? 1u : 0u;
	m.data.data32[2] = dt->accept ? x11_dnd_action_atom(ci, dt->action, deadline) : XCB_ATOM_NONE;
	xcb_send_event(x11g.conn[ci].c, 0, dt->src, XCB_EVENT_MASK_NO_EVENT, (const char *)&m);
	x11g.dnd_finished++;
	x11g.answered = true;
}

/* pick a target atom offered by XdndEnter (preferring UTF8_STRING) */
static xcb_atom_t x11_dnd_pick_target(int ci, const xcb_client_message_event_t *cm, int64_t deadline)
{
	xcb_atom_t utf8 = x11_atom_q(ci, "UTF8_STRING", deadline);
	xcb_atom_t first = XCB_ATOM_NONE;
	if (cm->data.data32[1] & 1u) {
		xcb_atom_t tl = x11_atom_q(ci, "XdndTypeList", deadline);
		if (tl != XCB_ATOM_NONE && cm->data.data32[0] != XCB_WINDOW_NONE) {
			xcb_get_property_cookie_t ck = xcb_get_property(
				x11g.conn[ci].c, 0, cm->data.data32[0], tl,
				XCB_ATOM_ATOM, 0, 64);
			xcb_get_property_reply_t *r;
			if (!x11_wait_reply(ci, ck.sequence, deadline, (void **)&r) && r) {
				if (r->format == 32) {
					int n = xcb_get_property_value_length(r) / 4;
					const xcb_atom_t *a = xcb_get_property_value(r);
					for (int i = 0; i < n; i++) {
						if (a[i] == XCB_ATOM_NONE)
							continue;
						if (first == XCB_ATOM_NONE)
							first = a[i];
						if (a[i] == utf8) {
							first = utf8;
							break;
						}
					}
				}
				free(r);
			}
		}
	} else {
		for (int i = 2; i < 5; i++) {
			xcb_atom_t a = cm->data.data32[i];
			if (a == XCB_ATOM_NONE)
				continue;
			if (first == XCB_ATOM_NONE)
				first = a;
			if (a == utf8) {
				first = utf8;
				break;
			}
		}
	}
	return first != XCB_ATOM_NONE ? first : utf8;
}

/* XDnD targets answer XdndEnter/XdndPosition/XdndDrop/SelectionNotify */
static void x11_dnd_serve(int ci, xcb_generic_event_t *ev, int64_t deadline)
{
	uint8_t t = ev->response_type & 0x7f;
	xcb_connection_t *c = x11g.conn[ci].c;
	if (t == XCB_CLIENT_MESSAGE) {
		xcb_client_message_event_t *cm = (xcb_client_message_event_t *)ev;
		struct x11_dndtarget *dt = NULL;
		for (int i = 0; i < x11g.ndnd; i++)
			if (x11g.dnd[i].conn == ci && x11g.dnd[i].win == cm->window) {
				dt = &x11g.dnd[i];
				break;
			}
		if (!dt || cm->format != 32)
			return;
		xcb_atom_t enter = x11_atom_q(ci, "XdndEnter", deadline);
		xcb_atom_t pos = x11_atom_q(ci, "XdndPosition", deadline);
		xcb_atom_t drop = x11_atom_q(ci, "XdndDrop", deadline);
		xcb_atom_t leave = x11_atom_q(ci, "XdndLeave", deadline);
		if (cm->type == enter && enter != XCB_ATOM_NONE) {
			x11g.dnd_enter++;
			dt->src = cm->data.data32[0];
			dt->target = x11_dnd_pick_target(ci, cm, deadline);
			dt->waiting_sel = false;
			dt->incr = false;
			x11_dnd_send_status(ci, dt, deadline);
		} else if (cm->type == pos && pos != XCB_ATOM_NONE) {
			x11g.dnd_position++;
			if (cm->data.data32[0] != XCB_WINDOW_NONE)
				dt->src = cm->data.data32[0];
			x11_dnd_send_status(ci, dt, deadline);
		} else if (cm->type == drop && drop != XCB_ATOM_NONE) {
			x11g.dnd_drop++;
			if (cm->data.data32[0] != XCB_WINDOW_NONE)
				dt->src = cm->data.data32[0];
			xcb_atom_t sel = x11_atom_q(ci, "XdndSelection", deadline);
			xcb_atom_t prop = x11_atom_q(ci, "WLFZ_DND", deadline);
			xcb_atom_t tgt = dt->target != XCB_ATOM_NONE ? dt->target :
					 x11_atom_q(ci, "UTF8_STRING", deadline);
			if (sel != XCB_ATOM_NONE && prop != XCB_ATOM_NONE && tgt != XCB_ATOM_NONE) {
				dt->prop = prop;
				dt->waiting_sel = true;
				dt->incr = false;
				xcb_convert_selection(c, dt->win, sel, tgt, prop, XCB_CURRENT_TIME);
				x11g.answered = true;
			} else {
				x11_dnd_send_finished(ci, dt, deadline);
			}
		} else if (cm->type == leave && leave != XCB_ATOM_NONE) {
			/* wlroots sends XdndLeave right after XdndDrop: keep src/waiting_sel
			 * until SelectionNotify completes and XdndFinished goes out */
			if (!dt->waiting_sel) {
				dt->src = XCB_WINDOW_NONE;
				dt->incr = false;
			}
		}
	} else if (t == XCB_SELECTION_NOTIFY) {
		xcb_selection_notify_event_t *e = (xcb_selection_notify_event_t *)ev;
		xcb_atom_t sel = x11_atom_q(ci, "XdndSelection", deadline);
		if (sel == XCB_ATOM_NONE || e->selection != sel)
			return;
		for (int i = 0; i < x11g.ndnd; i++) {
			struct x11_dndtarget *dt = &x11g.dnd[i];
			if (dt->conn != ci || dt->win != e->requestor || !dt->waiting_sel)
				continue;
			if (e->property == XCB_ATOM_NONE) {
				dt->waiting_sel = false;
				x11_dnd_send_finished(ci, dt, deadline);
				return;
			}
			xcb_atom_t incr = x11_atom_q(ci, "INCR", deadline);
			xcb_get_property_cookie_t ck = xcb_get_property(
				c, 1, dt->win, e->property, XCB_GET_PROPERTY_TYPE_ANY, 0, 0x10000);
			xcb_get_property_reply_t *r;
			bool is_incr = false;
			if (!x11_wait_reply(ci, ck.sequence, deadline, (void **)&r) && r) {
				is_incr = incr != XCB_ATOM_NONE && r->type == incr;
				free(r);
			}
			if (is_incr) {
				dt->incr = true;
				dt->prop = e->property;
				x11g.answered = true;
			} else {
				dt->waiting_sel = false;
				x11_dnd_send_finished(ci, dt, deadline);
			}
			return;
		}
	} else if (t == XCB_PROPERTY_NOTIFY) {
		xcb_property_notify_event_t *e = (xcb_property_notify_event_t *)ev;
		if (e->state != XCB_PROPERTY_NEW_VALUE)
			return;
		for (int i = 0; i < x11g.ndnd; i++) {
			struct x11_dndtarget *dt = &x11g.dnd[i];
			if (dt->conn != ci || dt->win != e->window || !dt->incr || dt->prop != e->atom)
				continue;
			xcb_get_property_cookie_t ck = xcb_get_property(
				c, 1, dt->win, e->atom, XCB_GET_PROPERTY_TYPE_ANY, 0, 0x10000);
			xcb_get_property_reply_t *r;
			int len = 0;
			if (!x11_wait_reply(ci, ck.sequence, deadline, (void **)&r) && r) {
				len = xcb_get_property_value_length(r);
				free(r);
			}
			x11g.answered = true;
			if (len == 0) {
				dt->incr = false;
				dt->waiting_sel = false;
				x11_dnd_send_finished(ci, dt, deadline);
			}
			return;
		}
	}
}

static void x11_record(int ci, xcb_generic_event_t *ev, int64_t deadline)
{
	uint8_t t = ev->response_type & 0x7f;
	if (t == 0) {
		x11_note_error(ci, (xcb_generic_error_t *)ev);
		return;
	}
	x11g.events++;
	char k[96];
	if (x11g.conn[ci].shape_event && t == x11g.conn[ci].shape_event) {
		snprintf(k, sizeof k, "ShapeNotify");
	} else if (t == XCB_CLIENT_MESSAGE) {
		xcb_client_message_event_t *cm = (xcb_client_message_event_t *)ev;
		char a[40], b[40] = "";
		x11_atom_name(ci, cm->type, deadline, a, sizeof a);
		if (cm->format == 32 && cm->type != XCB_ATOM_NONE && !strcmp(a, "WM_PROTOCOLS"))
			x11_atom_name(ci, cm->data.data32[0], deadline, b, sizeof b);
		snprintf(k, sizeof k, "ClientMessage:%s%s%s", a, *b ? ":" : "", b);
	} else if (t < sizeof x11_event_names / sizeof x11_event_names[0] && x11_event_names[t]) {
		snprintf(k, sizeof k, "%s", x11_event_names[t]);
	} else {
		snprintf(k, sizeof k, "Event:%u", t);
	}
	x11_count(k);
	if (x11g.log_mask & (1u << ci))
		x11_log_event(ci, ev, k, deadline);
	if (x11g.nselown || x11g.nincr || x11g.nowners)
		x11_serve(ci, ev, deadline);
	if (x11g.ndnd)
		x11_dnd_serve(ci, ev, deadline);
}

static void x11_drain(int ci, int64_t deadline)
{
	struct x11_conn *c = &x11g.conn[ci];
	xcb_generic_event_t *ev;
	while ((ev = xcb_poll_for_event(c->c))) {
		x11_record(ci, ev, deadline);
		free(ev);
	}
	if (x11g.exit_mask & (1u << ci)) {
		/* exit=: the owner exits (its connection closes) */
		x11g.exit_mask &= ~(1u << ci);
		x11g.sel_exited++;
		x11_free_conn(ci);
		return;
	}
	if (x11g.answered && !c->dead) {
		xcb_flush(c->c);
		x11g.answered = false;
	}
	if (xcb_connection_has_error(c->c))
		x11_mark_dead(ci);
}

/* one wl_display.sync on a fresh connection to $WAYLAND_DISPLAY: orders
 * the window manager's handling of what Xwayland sent it (it runs in the
 * compositor's event loop) before the next op. Best effort. */
static void x11_wl_sync(int64_t deadline)
{
	const char *wd = getenv("WAYLAND_DISPLAY"), *rt = getenv("XDG_RUNTIME_DIR");
	if (!wd || !*wd)
		return;
	struct sockaddr_un sa = {.sun_family = AF_UNIX};
	int n = wd[0] == '/' ? snprintf(sa.sun_path, sizeof sa.sun_path, "%s", wd) :
		rt ? snprintf(sa.sun_path, sizeof sa.sun_path, "%s/%s", rt, wd) : -1;
	if (n < 0 || (size_t)n >= sizeof sa.sun_path)
		return;
	int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return;
	/* wl_display(1).sync(new_id 2) */
	uint32_t msg[3] = {1, (12u << 16) | 0, 2};
	if (connect(fd, (struct sockaddr *)&sa, sizeof sa) == 0 &&
	    send(fd, msg, sizeof msg, MSG_NOSIGNAL) == sizeof msg) {
		uint8_t buf[4096];
		size_t have = 0;
		int64_t end = x11_now_ms() + 1000;
		if (end > deadline)
			end = deadline;
		for (;;) {
			int64_t rem = end - x11_now_ms();
			if (rem <= 0)
				break;
			struct pollfd pfd = {.fd = fd, .events = POLLIN};
			if (poll(&pfd, 1, (int)rem) <= 0)
				break;
			ssize_t r = recv(fd, buf + have, sizeof buf - have, 0);
			if (r <= 0)
				break;
			have += r;
			bool done = false;
			while (have >= 8) {
				uint32_t h[2];
				memcpy(h, buf, 8);
				size_t sz = h[1] >> 16;
				if (sz < 8 || have < sz)
					break;
				if ((h[0] == 2 || h[0] == 1) && (h[1] & 0xffff) == 0)
					done = true;
				memmove(buf, buf + sz, have - sz);
				have -= sz;
			}
			if (done || have == sizeof buf)
				break;
		}
	}
	close(fd);
}

/* ---- parsing ---- */

struct x11_tok {
	const char *s;
	size_t n;
};

static int x11_tokenize(const char *s, size_t len, struct x11_tok *t, int max)
{
	int n = 0;
	size_t i = 0;
	while (i < len) {
		if (s[i] == ' ' || s[i] == '\t') {
			i++;
			continue;
		}
		if (n == max)
			return -1;
		size_t j = i;
		while (j < len && s[j] != ' ' && s[j] != '\t') {
			if (s[j] == '"') {
				j++;
				while (j < len && s[j] != '"')
					j += s[j] == '\\' && j + 1 < len ? 2 : 1;
				if (j >= len)
					return -1;
			}
			j++;
		}
		t[n].s = s + i;
		t[n++].n = j - i;
		i = j;
	}
	return n;
}

static bool x11_is(const struct x11_tok *t, const char *w)
{
	return t->n == strlen(w) && !memcmp(t->s, w, t->n);
}

static bool x11_prefix(const struct x11_tok *t, const char *p, struct x11_tok *rest)
{
	size_t l = strlen(p);
	if (t->n < l || memcmp(t->s, p, l))
		return false;
	rest->s = t->s + l;
	rest->n = t->n - l;
	return true;
}

/* decimal or 0x hex, optional sign, also with an i: / u: prefix */
static bool x11_num(const struct x11_tok *t, int64_t lo, int64_t hi, int64_t *out)
{
	char b[32];
	struct x11_tok r = *t;
	if (r.n >= 2 && (r.s[0] == 'i' || r.s[0] == 'u') && r.s[1] == ':') {
		r.s += 2;
		r.n -= 2;
	}
	if (r.n == 0 || r.n >= sizeof b)
		return false;
	memcpy(b, r.s, r.n);
	b[r.n] = '\0';
	const char *q = b;
	bool neg = *q == '-';
	if (*q == '-' || *q == '+')
		q++;
	int base = q[0] == '0' && (q[1] == 'x' || q[1] == 'X') ? 16 : 10;
	if (base == 16)
		q += 2;
	if (!*q)
		return false;
	for (const char *c = q; *c; c++)
		if (!(base == 16 ? isxdigit((unsigned char)*c) : isdigit((unsigned char)*c)))
			return false;
	errno = 0;
	unsigned long long v = strtoull(q, NULL, base);
	if (errno == ERANGE || v > (1ull << 40))
		return false;
	int64_t r64 = neg ? -(int64_t)v : (int64_t)v;
	if (r64 < lo || r64 > hi)
		return false;
	*out = r64;
	return true;
}

/* s:"..." with C escapes (\n \t \r \0 \\ \" \xHH); appends to out */
static bool x11_str(const struct x11_tok *t, uint8_t *out, size_t *len, size_t cap)
{
	struct x11_tok r;
	if (!x11_prefix(t, "s:", &r) || r.n < 2 || r.s[0] != '"' || r.s[r.n - 1] != '"')
		return false;
	for (size_t i = 1; i + 1 < r.n; i++) {
		uint8_t c = (uint8_t)r.s[i];
		if (c == '\\' && i + 2 < r.n) {
			char e = r.s[++i];
			if (e == 'n') c = '\n';
			else if (e == 't') c = '\t';
			else if (e == 'r') c = '\r';
			else if (e == '0') c = 0;
			else if (e == 'x' && i + 2 < r.n && isxdigit((unsigned char)r.s[i + 1]) &&
				 isxdigit((unsigned char)r.s[i + 2])) {
				char h[3] = {r.s[i + 1], r.s[i + 2], 0};
				c = (uint8_t)strtoul(h, NULL, 16);
				i += 2;
			} else c = (uint8_t)e;
		}
		if (*len >= cap)
			return false;
		out[(*len)++] = c;
	}
	return true;
}

static int x11_conn_index(const struct x11_tok *t)
{
	if (t->n == 2 && t->s[0] == 'x' && t->s[1] >= '0' && t->s[1] < '0' + X11_MAX_CONN)
		return t->s[1] - '0';
	return -1;
}

static bool x11_valid_name(const struct x11_tok *t)
{
	if (t->n == 0 || t->n >= X11_NAME_MAX || !(isalpha((unsigned char)t->s[0]) || t->s[0] == '_'))
		return false;
	for (size_t i = 1; i < t->n; i++)
		if (!(isalnum((unsigned char)t->s[i]) || t->s[i] == '_'))
			return false;
	return !x11_is(t, "root") && !x11_is(t, "none");
}

static struct x11_win *x11_find_win(const struct x11_tok *t)
{
	for (int i = 0; i < x11g.nwin; i++)
		if (strlen(x11g.win[i].name) == t->n && !memcmp(x11g.win[i].name, t->s, t->n))
			return &x11g.win[i];
	return NULL;
}

/* a window operand: NAME, root (of connection ci), none, or a number */
static const char *x11_window_ref(int ci, const struct x11_tok *t, xcb_window_t *out)
{
	int64_t v;
	if (x11_is(t, "root")) {
		*out = x11g.conn[ci].root;
		return NULL;
	}
	if (x11_is(t, "none")) {
		*out = XCB_WINDOW_NONE;
		return NULL;
	}
	if (x11_num(t, 0, 0xffffffffll, &v)) {
		*out = (xcb_window_t)v;
		return NULL;
	}
	struct x11_win *w = x11_find_win(t);
	if (!w)
		return "x11_unknown_name";
	*out = w->xid;
	return NULL;
}

/* the live connection that owns window token t */
static const char *x11_owner(const struct x11_tok *t, int *ci, xcb_window_t *xid)
{
	struct x11_win *w = x11_find_win(t);
	if (!w)
		return "x11_unknown_name";
	struct x11_conn *c = &x11g.conn[w->conn];
	if (!c->used)
		return "x11_no_conn";
	if (c->dead)
		return "x11_conn_dead";
	*ci = w->conn;
	*xid = w->xid;
	return NULL;
}

static const char *x11_live_conn(const struct x11_tok *t, int *ci)
{
	*ci = x11_conn_index(t);
	if (*ci < 0)
		return "x11_syntax";
	if (!x11g.conn[*ci].used)
		return "x11_no_conn";
	if (x11g.conn[*ci].dead)
		return "x11_conn_dead";
	return NULL;
}

/* a 16/32-bit value: number, a:ATOM, w:WINDOW (or root/none) */
static int x11_value(int ci, const struct x11_tok *t, int64_t deadline, uint32_t *out,
		     const char **why)
{
	struct x11_tok r;
	int64_t v;
	if (x11_prefix(t, "a:", &r)) {
		xcb_atom_t a;
		int rc = x11_atom(ci, r.s, r.n, deadline, &a);
		if (rc) {
			*why = rc == -2 ? "x11_timeout" : rc == -3 ? "x11_x_error" : "x11_conn_dead";
			return rc;
		}
		*out = a;
		return 0;
	}
	if (x11_prefix(t, "w:", &r)) {
		xcb_window_t w;
		if ((*why = x11_window_ref(ci, &r, &w)))
			return -1;
		*out = w;
		return 0;
	}
	if (x11_is(t, "none")) {
		*out = 0;
		return 0;
	}
	if (!x11_num(t, -0x80000000ll, 0xffffffffll, &v)) {
		*why = "x11_syntax";
		return -1;
	}
	*out = (uint32_t)v;
	return 0;
}

/* an event mask: `none`, or names joined by commas */
static const struct {
	const char *name;
	uint32_t mask;
} x11_masks[] = {
	{"key", XCB_EVENT_MASK_KEY_PRESS | XCB_EVENT_MASK_KEY_RELEASE},
	{"button", XCB_EVENT_MASK_BUTTON_PRESS | XCB_EVENT_MASK_BUTTON_RELEASE},
	{"motion", XCB_EVENT_MASK_POINTER_MOTION},
	{"enter", XCB_EVENT_MASK_ENTER_WINDOW | XCB_EVENT_MASK_LEAVE_WINDOW},
	{"focus", XCB_EVENT_MASK_FOCUS_CHANGE},
	{"structure", XCB_EVENT_MASK_STRUCTURE_NOTIFY},
	{"substructure", XCB_EVENT_MASK_SUBSTRUCTURE_NOTIFY},
	{"property", XCB_EVENT_MASK_PROPERTY_CHANGE},
	{"exposure", XCB_EVENT_MASK_EXPOSURE},
};

#define X11_POINTER_MASK (XCB_EVENT_MASK_BUTTON_PRESS | XCB_EVENT_MASK_BUTTON_RELEASE | \
			  XCB_EVENT_MASK_POINTER_MOTION | XCB_EVENT_MASK_ENTER_WINDOW | \
			  XCB_EVENT_MASK_LEAVE_WINDOW)

static bool x11_mask(const struct x11_tok *t, uint32_t *out)
{
	*out = 0;
	if (x11_is(t, "none"))
		return true;
	if (t->n && t->s[t->n - 1] == ',')
		return false;
	size_t i = 0;
	while (i < t->n) {
		size_t j = i;
		while (j < t->n && t->s[j] != ',')
			j++;
		struct x11_tok part = {t->s + i, j - i};
		size_t m;
		for (m = 0; m < sizeof x11_masks / sizeof x11_masks[0]; m++)
			if (x11_is(&part, x11_masks[m].name))
				break;
		if (m == sizeof x11_masks / sizeof x11_masks[0])
			return false;
		*out |= x11_masks[m].mask;
		i = j + 1;
	}
	return *out != 0;
}

static enum x11_result x11_fail(int rc, const char **why)
{
	if (rc == -2) {
		*why = "x11_timeout";
		return X11_TIMEOUT;
	}
	if (!*why)
		*why = rc == -3 ? "x11_x_error" : "x11_conn_dead";
	return X11_SKIPPED;
}

/* after a request: flush, notice a dead connection */
static enum x11_result x11_sent(int ci, const char **why)
{
	struct x11_conn *c = &x11g.conn[ci];
	xcb_flush(c->c);
	if (xcb_connection_has_error(c->c)) {
		x11_mark_dead(ci);
		*why = "x11_conn_dead";
		return X11_SKIPPED;
	}
	return X11_OK;
}

/* ---- data transfer checks (`xfercheck`) ---- */

/* a reply on a connection of our own, by the deadline (NULL: none) */
static void *x11_reply_by(xcb_connection_t *c, unsigned int seq, int64_t deadline)
{
	xcb_flush(c);
	for (;;) {
		void *r = NULL;
		xcb_generic_error_t *err = NULL;
		if (xcb_poll_for_reply(c, seq, &r, &err)) {
			free(err);
			return r;
		}
		int64_t rem = deadline - x11_now_ms();
		if (rem <= 0 || xcb_connection_has_error(c))
			return NULL;
		struct pollfd pfd = {.fd = xcb_get_file_descriptor(c), .events = POLLIN};
		poll(&pfd, 1, rem > 50 ? 50 : (int)rem);
	}
}

/* the root's children that are 10x10 at 0,0: the window manager's
 * selection windows and wlroots' windows of transfers from X11 owners
 * (xwm_selection_transfer_init), as `xwininfo -root -children` shows
 * them; -1 if the X server can't be asked by the deadline */
int x11_xfer_windows(int64_t deadline)
{
	const char *d = getenv("WLFZ_DISPLAY");
	if (!d || !*d)
		return -1;
	int screen = 0, n = -1;
	xcb_connection_t *c = xcb_connect(d, &screen);
	if (!c || xcb_connection_has_error(c))
		goto out;
	xcb_screen_iterator_t it = xcb_setup_roots_iterator(xcb_get_setup(c));
	for (int i = 0; i < screen && it.rem; i++)
		xcb_screen_next(&it);
	if (!it.rem)
		goto out;
	xcb_query_tree_reply_t *tr = x11_reply_by(c, xcb_query_tree(c, it.data->root).sequence,
						  deadline);
	if (!tr)
		goto out;
	int nk = xcb_query_tree_children_length(tr);
	xcb_window_t *kids = xcb_query_tree_children(tr);
	unsigned int *seq = malloc(sizeof *seq * (nk ? nk : 1));
	if (seq) {
		for (int i = 0; i < nk; i++)
			seq[i] = xcb_get_geometry(c, kids[i]).sequence;
		n = 0;
		for (int i = 0; i < nk; i++) {
			xcb_get_geometry_reply_t *g = x11_reply_by(c, seq[i], deadline);
			/* gone since the query: not counted; no answer: unknown */
			if (!g && x11_now_ms() >= deadline) {
				n = -1;
				break;
			}
			if (g && g->x == 0 && g->y == 0 && g->width == 10 && g->height == 10)
				n++;
			free(g);
		}
		free(seq);
	}
	free(tr);
out:
	if (c)
		xcb_disconnect(c);
	return n;
}

/* ---- sub-commands ---- */

static enum x11_result x11_connect(int ci, int64_t deadline, const char **why)
{
	struct x11_conn *c = &x11g.conn[ci];
	/* a connection the server closed (KillClient) is reaped: the
	 * client starts again, as a killed program's user would */
	if (c->used && c->dead)
		x11_free_conn(ci);
	if (c->used) {
		*why = "x11_already_connected";
		return X11_SKIPPED;
	}
	/* WLFZ_DISPLAY only, never DISPLAY: a program must not open windows
	 * on the X server of whoever runs the fuzzer */
	const char *d = getenv("WLFZ_DISPLAY");
	if (!d || !*d) {
		*why = "x11_no_display";
		return X11_SKIPPED;
	}
	int screen = 0;
	xcb_connection_t *xc = xcb_connect(d, &screen);
	if (!xc || xcb_connection_has_error(xc)) {
		if (xc)
			xcb_disconnect(xc);
		*why = "x11_connect_failed";
		return X11_SKIPPED;
	}
	xcb_screen_iterator_t it = xcb_setup_roots_iterator(xcb_get_setup(xc));
	for (int i = 0; i < screen && it.rem; i++)
		xcb_screen_next(&it);
	if (!it.rem) {
		xcb_disconnect(xc);
		*why = "x11_connect_failed";
		return X11_SKIPPED;
	}
	c->c = xc;
	c->root = it.data->root;
	c->used = true;
	c->dead = false;
	x11g.connected_mask |= 1u << ci;
	/* wait (bounded) for a window manager: WM_S0 has an owner */
	int64_t end = x11_now_ms() + X11_CONNECT_WM_MS;
	if (end > deadline)
		end = deadline;
	xcb_atom_t wm_s0;
	int rc = x11_atom(ci, "WM_S0", 5, end, &wm_s0);
	for (;;) {
		if (rc)
			break;
		xcb_get_selection_owner_cookie_t ck = xcb_get_selection_owner(xc, wm_s0);
		xcb_get_selection_owner_reply_t *r;
		rc = x11_wait_reply(ci, ck.sequence, end, (void **)&r);
		bool owned = r && r->owner != XCB_WINDOW_NONE;
		free(r);
		if (rc || owned)
			break;
		struct timespec ts = {0, 10 * 1000000};
		nanosleep(&ts, NULL);
		if (x11_now_ms() >= end) {
			rc = -2;
			break;
		}
	}
	if (rc == -1 || rc == -3) {
		*why = rc == -1 ? "x11_conn_dead" : "x11_x_error";
		return X11_SKIPPED;
	}
	if (rc == -2)
		x11g.no_wm_mask |= 1u << ci;
	if (x11g.xcheck && x11g.xwin_base == -2 && rc == 0)
		x11g.xwin_base = x11_xfer_windows(deadline);
	return X11_OK;
}

static enum x11_result x11_create(struct x11_tok *t, int n, int64_t deadline, const char **why)
{
	/* create X W PARENT X Y WIDTH HEIGHT [bw=N] [or] [io] [ev=MASK] */
	int ci;
	int64_t v[4], bw = 0;
	if (n < 8) {
		*why = "x11_syntax";
		return X11_SKIPPED;
	}
	if ((*why = x11_live_conn(&t[1], &ci)))
		return X11_SKIPPED;
	if (!x11_valid_name(&t[2])) {
		*why = "x11_syntax";
		return X11_SKIPPED;
	}
	if (x11_find_win(&t[2])) {
		*why = "x11_name_taken";
		return X11_SKIPPED;
	}
	if (x11g.nwin == X11_MAX_WIN) {
		*why = "x11_limit";
		return X11_SKIPPED;
	}
	xcb_window_t parent;
	if ((*why = x11_window_ref(ci, &t[3], &parent)))
		return X11_SKIPPED;
	if (!x11_num(&t[4], -32768, 32767, &v[0]) || !x11_num(&t[5], -32768, 32767, &v[1]) ||
	    !x11_num(&t[6], 0, 65535, &v[2]) || !x11_num(&t[7], 0, 65535, &v[3])) {
		*why = "x11_syntax";
		return X11_SKIPPED;
	}
	bool or = false, io = false;
	uint32_t evmask = XCB_EVENT_MASK_STRUCTURE_NOTIFY | XCB_EVENT_MASK_PROPERTY_CHANGE |
			  XCB_EVENT_MASK_FOCUS_CHANGE;
	for (int i = 8; i < n; i++) {
		struct x11_tok r;
		if (x11_is(&t[i], "or"))
			or = true;
		else if (x11_is(&t[i], "io"))
			io = true;
		else if (x11_prefix(&t[i], "bw=", &r) && x11_num(&r, 0, 65535, &bw))
			;
		else if (x11_prefix(&t[i], "ev=", &r) && x11_mask(&r, &evmask))
			;
		else {
			*why = "x11_syntax";
			return X11_SKIPPED;
		}
	}
	struct x11_conn *c = &x11g.conn[ci];
	xcb_window_t w = xcb_generate_id(c->c);
	uint32_t mask = 0, vals[3];
	int k = 0;
	if (!io) {
		mask |= XCB_CW_BACK_PIXEL;
		vals[k++] = 0x00808080;
	}
	if (or) {
		mask |= XCB_CW_OVERRIDE_REDIRECT;
		vals[k++] = 1;
	}
	mask |= XCB_CW_EVENT_MASK;
	vals[k++] = evmask;
	xcb_create_window(c->c, XCB_COPY_FROM_PARENT, w, parent, (int16_t)v[0], (int16_t)v[1],
			  (uint16_t)v[2], (uint16_t)v[3], io ? 0 : (uint16_t)bw,
			  io ? XCB_WINDOW_CLASS_INPUT_ONLY : XCB_WINDOW_CLASS_INPUT_OUTPUT,
			  XCB_COPY_FROM_PARENT, mask, vals);
	struct x11_win *nw = &x11g.win[x11g.nwin++];
	memcpy(nw->name, t[2].s, t[2].n);
	nw->name[t[2].n] = '\0';
	nw->conn = ci;
	nw->gen = c->gen;
	nw->xid = w;
	return x11_sent(ci, why);
}

static enum x11_result x11_configure(int ci, xcb_window_t w, struct x11_tok *t, int n,
				     const char **why)
{
	static const struct { const char *k; uint16_t bit; int64_t lo, hi; } keys[] = {
		{"x=", XCB_CONFIG_WINDOW_X, -32768, 32767},
		{"y=", XCB_CONFIG_WINDOW_Y, -32768, 32767},
		{"w=", XCB_CONFIG_WINDOW_WIDTH, 0, 65535},
		{"h=", XCB_CONFIG_WINDOW_HEIGHT, 0, 65535},
		{"bw=", XCB_CONFIG_WINDOW_BORDER_WIDTH, 0, 65535},
		{"sibling=", XCB_CONFIG_WINDOW_SIBLING, 0, 0},
		{"stack=", XCB_CONFIG_WINDOW_STACK_MODE, 0, 0},
	};
	static const char *const stack[] = {"above", "below", "topif", "bottomif", "opposite"};
	uint32_t vals[7] = {0};
	uint16_t mask = 0;
	for (int i = 0; i < n; i++) {
		size_t j;
		struct x11_tok r;
		for (j = 0; j < 7; j++)
			if (x11_prefix(&t[i], keys[j].k, &r))
				break;
		if (j == 7) {
			*why = "x11_syntax";
			return X11_SKIPPED;
		}
		if (keys[j].bit == XCB_CONFIG_WINDOW_SIBLING) {
			xcb_window_t s;
			if ((*why = x11_window_ref(ci, &r, &s)))
				return X11_SKIPPED;
			vals[j] = s;
		} else if (keys[j].bit == XCB_CONFIG_WINDOW_STACK_MODE) {
			size_t m;
			for (m = 0; m < 5; m++)
				if (x11_is(&r, stack[m]))
					break;
			if (m == 5) {
				*why = "x11_syntax";
				return X11_SKIPPED;
			}
			vals[j] = (uint32_t)m;
		} else {
			int64_t v;
			if (!x11_num(&r, keys[j].lo, keys[j].hi, &v)) {
				*why = "x11_syntax";
				return X11_SKIPPED;
			}
			vals[j] = (uint32_t)v;
		}
		mask |= keys[j].bit;
	}
	/* the value list is in mask bit order */
	uint32_t list[7];
	int k = 0;
	for (int j = 0; j < 7; j++)
		if (mask & keys[j].bit)
			list[k++] = vals[j];
	xcb_configure_window(x11g.conn[ci].c, w, mask, list);
	return x11_sent(ci, why);
}

static enum x11_result x11_prop(int ci, xcb_window_t w, struct x11_tok *t, int n,
				int64_t deadline, const char **why)
{
	/* ATOM TYPE FORMAT [mode=...] VALUE... */
	int64_t fmt;
	if (n < 3 || !x11_num(&t[2], 0, 255, &fmt) || (fmt != 8 && fmt != 16 && fmt != 32)) {
		*why = "x11_syntax";
		return X11_SKIPPED;
	}
	xcb_atom_t prop, type;
	int rc = x11_atom(ci, t[0].s, t[0].n, deadline, &prop);
	if (!rc)
		rc = x11_atom(ci, t[1].s, t[1].n, deadline, &type);
	if (rc)
		return x11_fail(rc, why);
	int i = 3;
	uint8_t mode = XCB_PROP_MODE_REPLACE;
	struct x11_tok r;
	if (i < n && x11_prefix(&t[i], "mode=", &r)) {
		if (x11_is(&r, "replace"))
			mode = XCB_PROP_MODE_REPLACE;
		else if (x11_is(&r, "prepend"))
			mode = XCB_PROP_MODE_PREPEND;
		else if (x11_is(&r, "append"))
			mode = XCB_PROP_MODE_APPEND;
		else {
			*why = "x11_syntax";
			return X11_SKIPPED;
		}
		i++;
	}
	static uint8_t buf[X11_MAX_PROP];
	size_t len = 0;
	for (; i < n; i++) {
		if (fmt == 8) {
			int64_t b;
			if (x11_str(&t[i], buf, &len, sizeof buf))
				continue;
			if (!x11_num(&t[i], -128, 255, &b) || len >= sizeof buf) {
				*why = len >= sizeof buf ? "x11_limit" : "x11_syntax";
				return X11_SKIPPED;
			}
			buf[len++] = (uint8_t)b;
			continue;
		}
		uint32_t v;
		int vr = x11_value(ci, &t[i], deadline, &v, why);
		if (vr)
			return vr == -2 ? X11_TIMEOUT : X11_SKIPPED;
		if (len + fmt / 8 > sizeof buf) {
			*why = "x11_limit";
			return X11_SKIPPED;
		}
		if (fmt == 16) {
			uint16_t h = (uint16_t)v;
			memcpy(buf + len, &h, 2);
		} else {
			memcpy(buf + len, &v, 4);
		}
		len += fmt / 8;
	}
	xcb_change_property(x11g.conn[ci].c, mode, w, prop, type, (uint8_t)fmt,
			    (uint32_t)(len / (fmt / 8)), buf);
	return x11_sent(ci, why);
}

static enum x11_result x11_msg(struct x11_tok *t, int n, int64_t deadline, const char **why)
{
	/* msg X WINDOW TYPE [to=root|WIN] [mask=redirect|notify|none] [fmt=8|16|32] V... */
	int ci;
	if (n < 4) {
		*why = "x11_syntax";
		return X11_SKIPPED;
	}
	if ((*why = x11_live_conn(&t[1], &ci)))
		return X11_SKIPPED;
	xcb_window_t about, dest;
	if ((*why = x11_window_ref(ci, &t[2], &about)))
		return X11_SKIPPED;
	xcb_atom_t type;
	int rc = x11_atom(ci, t[3].s, t[3].n, deadline, &type);
	if (rc)
		return x11_fail(rc, why);
	dest = x11g.conn[ci].root;
	uint32_t mask = XCB_EVENT_MASK_SUBSTRUCTURE_REDIRECT | XCB_EVENT_MASK_SUBSTRUCTURE_NOTIFY;
	int64_t fmt = 32;
	int i = 4;
	for (; i < n; i++) {
		struct x11_tok r;
		if (x11_prefix(&t[i], "to=", &r)) {
			if ((*why = x11_window_ref(ci, &r, &dest)))
				return X11_SKIPPED;
		} else if (x11_prefix(&t[i], "mask=", &r)) {
			if (x11_is(&r, "redirect"))
				mask = XCB_EVENT_MASK_SUBSTRUCTURE_REDIRECT |
				       XCB_EVENT_MASK_SUBSTRUCTURE_NOTIFY;
			else if (x11_is(&r, "notify"))
				mask = XCB_EVENT_MASK_SUBSTRUCTURE_NOTIFY;
			else if (x11_is(&r, "none"))
				mask = XCB_EVENT_MASK_NO_EVENT;
			else {
				*why = "x11_syntax";
				return X11_SKIPPED;
			}
		} else if (x11_prefix(&t[i], "fmt=", &r)) {
			if (!x11_num(&r, 8, 32, &fmt) || (fmt != 8 && fmt != 16 && fmt != 32)) {
				*why = "x11_syntax";
				return X11_SKIPPED;
			}
		} else {
			break;
		}
	}
	xcb_client_message_event_t ev;
	memset(&ev, 0, sizeof ev);
	ev.response_type = XCB_CLIENT_MESSAGE;
	ev.format = (uint8_t)fmt;
	ev.window = about;
	ev.type = type;
	size_t blen = 0;
	int k = 0;
	for (; i < n; i++, k++) {
		if (fmt == 8) {
			int64_t b;
			if (x11_str(&t[i], ev.data.data8, &blen, 20))
				continue;
			if (!x11_num(&t[i], -128, 255, &b) || blen >= 20) {
				*why = "x11_syntax";
				return X11_SKIPPED;
			}
			ev.data.data8[blen++] = (uint8_t)b;
			continue;
		}
		if (k >= (fmt == 32 ? 5 : 10)) {
			*why = "x11_syntax";
			return X11_SKIPPED;
		}
		uint32_t v;
		int vr = x11_value(ci, &t[i], deadline, &v, why);
		if (vr)
			return vr == -2 ? X11_TIMEOUT : X11_SKIPPED;
		if (fmt == 32)
			ev.data.data32[k] = v;
		else
			ev.data.data16[k] = (uint16_t)v;
	}
	xcb_send_event(x11g.conn[ci].c, 0, dest, mask, (const char *)&ev);
	return x11_sent(ci, why);
}

static enum x11_result x11_sync(int ci, int64_t deadline, const char **why)
{
	int rc = x11_roundtrip(ci, deadline);
	if (!rc) {
		x11_wl_sync(deadline);
		rc = x11_roundtrip(ci, deadline);
	}
	if (rc != -2 && !x11g.conn[ci].dead)
		x11_drain(ci, deadline);
	if (rc)
		return x11_fail(rc, why);
	return X11_OK;
}

/* getprop WIN ATOM: read a property (typically one the window manager
 * set, like _NET_WM_STATE or WM_STATE) into the result */
static enum x11_result x11_getprop(int ci, xcb_window_t w, const struct x11_tok *wn,
				   const struct x11_tok *an, int64_t deadline, const char **why)
{
	xcb_atom_t a;
	int rc = x11_atom(ci, an->s, an->n, deadline, &a);
	if (rc)
		return x11_fail(rc, why);
	xcb_get_property_cookie_t ck = xcb_get_property(x11g.conn[ci].c, 0, w, a,
							XCB_GET_PROPERTY_TYPE_ANY, 0, 1024);
	xcb_get_property_reply_t *r;
	rc = x11_wait_reply(ci, ck.sequence, deadline, (void **)&r);
	if (rc)
		return x11_fail(rc, why);
	char key[80], val[200] = "";
	snprintf(key, sizeof key, "%.*s.%.*s", (int)wn->n, wn->s, (int)an->n, an->s);
	if (!r) {
		x11_note_read(key, "error");
		return X11_OK;
	}
	size_t o = 0;
	int n = xcb_get_property_value_length(r);
	const uint8_t *v = xcb_get_property_value(r);
	if (r->type == XCB_ATOM_NONE) {
		snprintf(val, sizeof val, "none");
	} else if (r->format == 8) {
		for (int i = 0; i < n && o + 1 < sizeof val; i++)
			val[o++] = v[i] >= 0x20 && v[i] < 0x7f ? (char)v[i] : '?';
		val[o] = '\0';
	} else {
		int cnt = n / (r->format / 8);
		for (int i = 0; i < cnt && o + 48 < sizeof val; i++) {
			uint32_t x;
			if (r->format == 16) {
				uint16_t h;
				memcpy(&h, v + 2 * i, 2);
				x = h;
			} else {
				memcpy(&x, v + 4 * i, 4);
			}
			char item[48];
			if (r->type == XCB_ATOM_ATOM && r->format == 32)
				x11_atom_name(ci, x, deadline, item, sizeof item);
			else
				snprintf(item, sizeof item, "%u", x);
			o += snprintf(val + o, sizeof val - o, "%s%s", i ? "," : "", item);
		}
	}
	free(r);
	x11_note_read(key, val);
	return X11_OK;
}

/* getgeom WIN: the window's geometry (as the window manager configured it) */
static enum x11_result x11_getgeom(int ci, xcb_window_t w, const struct x11_tok *wn,
				   int64_t deadline, const char **why)
{
	xcb_get_geometry_cookie_t ck = xcb_get_geometry(x11g.conn[ci].c, w);
	xcb_get_geometry_reply_t *r;
	int rc = x11_wait_reply(ci, ck.sequence, deadline, (void **)&r);
	if (rc)
		return x11_fail(rc, why);
	char key[80], val[64];
	snprintf(key, sizeof key, "%.*s.geometry", (int)wn->n, wn->s);
	if (r)
		snprintf(val, sizeof val, "%d,%d,%u,%u", r->x, r->y, r->width, r->height);
	else
		snprintf(val, sizeof val, "error");
	free(r);
	x11_note_read(key, val);
	return X11_OK;
}

/* ---- extensions, cursors, shape, xdnd ---- */

static int x11_ensure_shape(int ci, int64_t deadline, const char **why)
{
	struct x11_conn *cn = &x11g.conn[ci];
	if (cn->shape_checked) {
		if (!cn->shape_ok)
			*why = "x11_unsupported";
		return cn->shape_ok ? 0 : -4;
	}
	const xcb_query_extension_reply_t *ext = xcb_get_extension_data(cn->c, &xcb_shape_id);
	if (!ext || !ext->present) {
		cn->shape_checked = true;
		cn->shape_ok = false;
		*why = "x11_unsupported";
		return -4;
	}
	xcb_shape_query_version_cookie_t ck = xcb_shape_query_version(cn->c);
	xcb_shape_query_version_reply_t *r;
	int rc = x11_wait_reply(ci, ck.sequence, deadline, (void **)&r);
	if (rc)
		return rc;
	cn->shape_checked = true;
	if (!r) {
		cn->shape_ok = false;
		return -3;
	}
	cn->shape_ok = true;
	cn->shape_event = (uint8_t)(ext->first_event + XCB_SHAPE_NOTIFY);
	free(r);
	return 0;
}

static int x11_ensure_xfixes(int ci, int64_t deadline, const char **why)
{
	struct x11_conn *cn = &x11g.conn[ci];
	if (cn->xfixes_checked) {
		if (!cn->xfixes_ok)
			*why = "x11_unsupported";
		return cn->xfixes_ok ? 0 : -4;
	}
	const xcb_query_extension_reply_t *ext = xcb_get_extension_data(cn->c, &xcb_xfixes_id);
	if (!ext || !ext->present) {
		cn->xfixes_checked = true;
		cn->xfixes_ok = false;
		*why = "x11_unsupported";
		return -4;
	}
	xcb_xfixes_query_version_cookie_t ck = xcb_xfixes_query_version(cn->c, 5, 0);
	xcb_xfixes_query_version_reply_t *r;
	int rc = x11_wait_reply(ci, ck.sequence, deadline, (void **)&r);
	if (rc)
		return rc;
	cn->xfixes_checked = true;
	if (!r) {
		cn->xfixes_ok = false;
		return -3;
	}
	cn->xfixes_ok = r->major_version >= 4;
	free(r);
	if (!cn->xfixes_ok) {
		*why = "x11_unsupported";
		return -4;
	}
	return 0;
}

/* create a cursor on connection ci: glyph from the "cursor" font, or a 16x16
 * depth-1 pixmap cursor with a small mask; caller frees with xcb_free_cursor */
static xcb_cursor_t x11_make_cursor(int ci, bool is_font, uint16_t glyph)
{
	struct x11_conn *cn = &x11g.conn[ci];
	xcb_connection_t *c = cn->c;
	xcb_cursor_t cur = xcb_generate_id(c);
	if (is_font) {
		if (cn->cursor_font == XCB_NONE) {
			cn->cursor_font = xcb_generate_id(c);
			xcb_open_font(c, cn->cursor_font, 6, "cursor");
		}
		xcb_create_glyph_cursor(c, cur, cn->cursor_font, cn->cursor_font,
					glyph, (uint16_t)(glyph + 1),
					0, 0, 0, 0xffff, 0xffff, 0xffff);
		return cur;
	}
	xcb_pixmap_t src = xcb_generate_id(c);
	xcb_pixmap_t msk = xcb_generate_id(c);
	xcb_gcontext_t gc = xcb_generate_id(c);
	xcb_create_pixmap(c, 1, src, cn->root, 16, 16);
	xcb_create_pixmap(c, 1, msk, cn->root, 16, 16);
	uint32_t fg = 0;
	xcb_create_gc(c, gc, src, XCB_GC_FOREGROUND, &fg);
	xcb_rectangle_t full = {0, 0, 16, 16};
	xcb_poly_fill_rectangle(c, src, gc, 1, &full);
	xcb_poly_fill_rectangle(c, msk, gc, 1, &full);
	fg = 1;
	xcb_change_gc(c, gc, XCB_GC_FOREGROUND, &fg);
	xcb_rectangle_t mrect = {1, 1, 12, 12};
	xcb_rectangle_t srect = {2, 2, 10, 10};
	xcb_poly_fill_rectangle(c, msk, gc, 1, &mrect);
	xcb_poly_fill_rectangle(c, src, gc, 1, &srect);
	xcb_create_cursor(c, cur, src, msk, 0, 0, 0, 0xffff, 0xffff, 0xffff, 1, 1);
	xcb_free_gc(c, gc);
	xcb_free_pixmap(c, src);
	xcb_free_pixmap(c, msk);
	return cur;
}

static enum x11_result x11_cursor(int ci, xcb_window_t w, struct x11_tok *t, int n,
				  const char **why)
{
	/* cursor W font N | pixmap | none */
	xcb_connection_t *c = x11g.conn[ci].c;
	if (n == 1 && x11_is(&t[0], "none")) {
		uint32_t cur = XCB_CURSOR_NONE;
		xcb_change_window_attributes(c, w, XCB_CW_CURSOR, &cur);
		return x11_sent(ci, why);
	}
	if (n == 1 && x11_is(&t[0], "pixmap")) {
		xcb_cursor_t cur = x11_make_cursor(ci, false, 0);
		xcb_change_window_attributes(c, w, XCB_CW_CURSOR, &cur);
		xcb_free_cursor(c, cur);
		return x11_sent(ci, why);
	}
	int64_t glyph;
	if (n == 2 && x11_is(&t[0], "font") && x11_num(&t[1], 0, 152, &glyph)) {
		xcb_cursor_t cur = x11_make_cursor(ci, true, (uint16_t)glyph);
		xcb_change_window_attributes(c, w, XCB_CW_CURSOR, &cur);
		xcb_free_cursor(c, cur);
		return x11_sent(ci, why);
	}
	*why = "x11_syntax";
	return X11_SKIPPED;
}

static bool x11_rect(const struct x11_tok *t, xcb_rectangle_t *out)
{
	struct x11_tok parts[4];
	int np = 0;
	size_t i = 0;
	while (i <= t->n && np < 4) {
		size_t j = i;
		while (j < t->n && t->s[j] != ',')
			j++;
		parts[np].s = t->s + i;
		parts[np++].n = j - i;
		if (j == t->n)
			break;
		i = j + 1;
		if (i == t->n)
			return false;
	}
	if (np != 4 || i > t->n)
		return false;
	/* reject extra commas */
	for (size_t k = 0; k < parts[3].n; k++)
		if (parts[3].s[k] == ',')
			return false;
	int64_t x, y, w, h;
	if (!x11_num(&parts[0], -32768, 32767, &x) || !x11_num(&parts[1], -32768, 32767, &y) ||
	    !x11_num(&parts[2], 0, 65535, &w) || !x11_num(&parts[3], 0, 65535, &h))
		return false;
	out->x = (int16_t)x;
	out->y = (int16_t)y;
	out->width = (uint16_t)w;
	out->height = (uint16_t)h;
	return true;
}

static enum x11_result x11_shape(int ci, xcb_window_t w, struct x11_tok *t, int n,
				 int64_t deadline, const char **why)
{
	/* shape W input|bounding|clip RECT...|empty|none
	 * shape W select 0|1 */
	if (n < 2) {
		*why = "x11_syntax";
		return X11_SKIPPED;
	}
	int rc = x11_ensure_shape(ci, deadline, why);
	if (rc)
		return x11_fail(rc, why);
	xcb_connection_t *c = x11g.conn[ci].c;
	if (x11_is(&t[0], "select")) {
		int64_t en;
		if (n != 2 || !x11_num(&t[1], 0, 1, &en)) {
			*why = "x11_syntax";
			return X11_SKIPPED;
		}
		xcb_shape_select_input(c, w, (uint8_t)en);
		return x11_sent(ci, why);
	}
	uint8_t kind;
	if (x11_is(&t[0], "input"))
		kind = XCB_SHAPE_SK_INPUT;
	else if (x11_is(&t[0], "bounding"))
		kind = XCB_SHAPE_SK_BOUNDING;
	else if (x11_is(&t[0], "clip"))
		kind = XCB_SHAPE_SK_CLIP;
	else {
		*why = "x11_syntax";
		return X11_SKIPPED;
	}
	if (n == 2 && x11_is(&t[1], "none")) {
		xcb_shape_mask(c, XCB_SHAPE_SO_SET, kind, w, 0, 0, XCB_PIXMAP_NONE);
		return x11_sent(ci, why);
	}
	if (n == 2 && x11_is(&t[1], "empty")) {
		xcb_shape_rectangles(c, XCB_SHAPE_SO_SET, kind, XCB_CLIP_ORDERING_UNSORTED,
				     w, 0, 0, 0, NULL);
		return x11_sent(ci, why);
	}
	if (n - 1 > X11_MAX_SHAPE_RECTS) {
		*why = "x11_limit";
		return X11_SKIPPED;
	}
	xcb_rectangle_t rects[X11_MAX_SHAPE_RECTS];
	int nr = n - 1;
	for (int i = 0; i < nr; i++) {
		if (!x11_rect(&t[1 + i], &rects[i])) {
			*why = "x11_syntax";
			return X11_SKIPPED;
		}
	}
	xcb_shape_rectangles(c, XCB_SHAPE_SO_SET, kind, XCB_CLIP_ORDERING_UNSORTED,
			     w, 0, 0, (uint32_t)nr, rects);
	return x11_sent(ci, why);
}

static enum x11_result x11_dndtarget(struct x11_tok *t, int n, int64_t deadline, const char **why)
{
	/* dndtarget X W|none [accept=0|1] [action=copy|move|ask|private|none] [finish=0|1] */
	int ci;
	xcb_window_t w;
	if (n < 3) {
		*why = "x11_syntax";
		return X11_SKIPPED;
	}
	if ((*why = x11_live_conn(&t[1], &ci)) || (*why = x11_window_ref(ci, &t[2], &w)))
		return X11_SKIPPED;
	int64_t acc = 1, fin = 1;
	enum x11_dnd_action act = X11_DND_COPY;
	for (int i = 3; i < n; i++) {
		struct x11_tok r;
		if (x11_prefix(&t[i], "accept=", &r) && x11_num(&r, 0, 1, &acc))
			continue;
		if (x11_prefix(&t[i], "finish=", &r) && x11_num(&r, 0, 1, &fin))
			continue;
		if (x11_prefix(&t[i], "action=", &r)) {
			if (x11_is(&r, "copy"))
				act = X11_DND_COPY;
			else if (x11_is(&r, "move"))
				act = X11_DND_MOVE;
			else if (x11_is(&r, "ask"))
				act = X11_DND_ASK;
			else if (x11_is(&r, "private"))
				act = X11_DND_PRIVATE;
			else if (x11_is(&r, "none"))
				act = X11_DND_NONE;
			else {
				*why = "x11_syntax";
				return X11_SKIPPED;
			}
			continue;
		}
		*why = "x11_syntax";
		return X11_SKIPPED;
	}
	if (w == XCB_WINDOW_NONE) {
		x11_dnd_drop(ci, XCB_WINDOW_NONE);
		return X11_OK;
	}
	xcb_atom_t aware;
	int rc = x11_atom(ci, "XdndAware", 9, deadline, &aware);
	if (rc)
		return x11_fail(rc, why);
	struct x11_dndtarget *dt = NULL;
	for (int i = 0; i < x11g.ndnd; i++)
		if (x11g.dnd[i].conn == ci && x11g.dnd[i].win == w) {
			dt = &x11g.dnd[i];
			break;
		}
	if (!dt) {
		if (x11g.ndnd == X11_MAX_DND) {
			*why = "x11_limit";
			return X11_SKIPPED;
		}
		dt = &x11g.dnd[x11g.ndnd++];
		memset(dt, 0, sizeof *dt);
		dt->conn = ci;
		dt->win = w;
	}
	dt->accept = acc != 0;
	dt->action = act;
	dt->finish = fin != 0;
	uint32_t ver = 5;
	xcb_change_property(x11g.conn[ci].c, XCB_PROP_MODE_REPLACE, w, aware,
			    XCB_ATOM_ATOM, 32, 1, &ver);
	return x11_sent(ci, why);
}

/* grab X WINDOW kbd|ptr [owner] [confine=WINDOW] [ev=LIST] [cursor=font:N|pixmap|none]:
 * GrabKeyboard or GrabPointer (both modes async, CurrentTime). The reply's
 * status goes into the result as WINDOW.grab_kbd / WINDOW.grab_ptr. */
static enum x11_result x11_grab(struct x11_tok *t, int n, int64_t deadline, const char **why)
{
	static const char *const status[] = {
		"success", "already_grabbed", "invalid_time", "not_viewable", "frozen",
	};
	int ci;
	xcb_window_t w, confine = XCB_WINDOW_NONE;
	if (n < 4) {
		*why = "x11_syntax";
		return X11_SKIPPED;
	}
	if ((*why = x11_live_conn(&t[1], &ci)) || (*why = x11_window_ref(ci, &t[2], &w)))
		return X11_SKIPPED;
	bool kbd = x11_is(&t[3], "kbd");
	if (!kbd && !x11_is(&t[3], "ptr")) {
		*why = "x11_syntax";
		return X11_SKIPPED;
	}
	bool owner = false;
	uint32_t evmask = XCB_EVENT_MASK_BUTTON_PRESS | XCB_EVENT_MASK_BUTTON_RELEASE;
	int cur_mode = 0;       /* 0: none, 1: font, 2: pixmap */
	int64_t cur_glyph = 0;
	for (int i = 4; i < n; i++) {
		struct x11_tok r, f;
		if (x11_is(&t[i], "owner")) {
			owner = true;
		} else if (!kbd && x11_prefix(&t[i], "confine=", &r)) {
			if ((*why = x11_window_ref(ci, &r, &confine)))
				return X11_SKIPPED;
		} else if (!kbd && x11_prefix(&t[i], "ev=", &r) && x11_mask(&r, &evmask) &&
			   !(evmask & ~X11_POINTER_MASK)) {
			;
		} else if (!kbd && x11_prefix(&t[i], "cursor=", &r)) {
			if (x11_is(&r, "none")) {
				cur_mode = 0;
			} else if (x11_is(&r, "pixmap")) {
				cur_mode = 2;
			} else if (x11_prefix(&r, "font:", &f) && x11_num(&f, 0, 152, &cur_glyph)) {
				cur_mode = 1;
			} else {
				*why = "x11_syntax";
				return X11_SKIPPED;
			}
		} else {
			*why = "x11_syntax";
			return X11_SKIPPED;
		}
	}
	xcb_connection_t *c = x11g.conn[ci].c;
	unsigned int seq;
	if (kbd) {
		seq = xcb_grab_keyboard(c, owner, w, XCB_CURRENT_TIME, XCB_GRAB_MODE_ASYNC,
					XCB_GRAB_MODE_ASYNC).sequence;
	} else {
		xcb_cursor_t cur = cur_mode == 1 ? x11_make_cursor(ci, true, (uint16_t)cur_glyph) :
				   cur_mode == 2 ? x11_make_cursor(ci, false, 0) : XCB_CURSOR_NONE;
		seq = xcb_grab_pointer(c, owner, w, (uint16_t)evmask, XCB_GRAB_MODE_ASYNC,
				       XCB_GRAB_MODE_ASYNC, confine, cur,
				       XCB_CURRENT_TIME).sequence;
		if (cur != XCB_CURSOR_NONE)
			xcb_free_cursor(c, cur);
	}
	/* both replies have the status in the same place */
	xcb_grab_keyboard_reply_t *r;
	int rc = x11_wait_reply(ci, seq, deadline, (void **)&r);
	if (rc)
		return x11_fail(rc, why);
	char key[80];
	snprintf(key, sizeof key, "%.*s.grab_%s", (int)t[2].n, t[2].s, kbd ? "kbd" : "ptr");
	x11_note_read(key, !r ? "error" : r->status < 5 ? status[r->status] : "?");
	free(r);
	return X11_OK;
}

static enum x11_result x11_conn_op(const struct x11_tok *op, struct x11_tok *t, int n,
				   int64_t deadline, const char **why)
{
	int ci;
	if ((*why = x11_live_conn(&t[1], &ci)))
		return X11_SKIPPED;
	xcb_connection_t *c = x11g.conn[ci].c;
	if (x11_is(op, "ungrab")) {
		/* ungrab X kbd|ptr */
		if (n != 3 || !(x11_is(&t[2], "kbd") || x11_is(&t[2], "ptr"))) {
			*why = "x11_syntax";
			return X11_SKIPPED;
		}
		if (x11_is(&t[2], "kbd"))
			xcb_ungrab_keyboard(c, XCB_CURRENT_TIME);
		else
			xcb_ungrab_pointer(c, XCB_CURRENT_TIME);
		return x11_sent(ci, why);
	}
	if (x11_is(op, "select")) {
		/* select X WINDOW LIST: XSelectInput, on any window */
		xcb_window_t w;
		uint32_t mask;
		if (n != 4) {
			*why = "x11_syntax";
			return X11_SKIPPED;
		}
		if ((*why = x11_window_ref(ci, &t[2], &w)))
			return X11_SKIPPED;
		if (!x11_mask(&t[3], &mask)) {
			*why = "x11_syntax";
			return X11_SKIPPED;
		}
		xcb_change_window_attributes(c, w, XCB_CW_EVENT_MASK, &mask);
		return x11_sent(ci, why);
	}
	if (x11_is(op, "warp")) {
		/* warp X WINDOW X Y: WarpPointer to a position in WINDOW, as
		 * games and pointer-locking toolkits do */
		xcb_window_t w;
		int64_t px, py;
		if (n != 5 || !x11_num(&t[3], -32768, 32767, &px) || !x11_num(&t[4], -32768, 32767, &py)) {
			*why = "x11_syntax";
			return X11_SKIPPED;
		}
		if ((*why = x11_window_ref(ci, &t[2], &w)))
			return X11_SKIPPED;
		xcb_warp_pointer(c, XCB_WINDOW_NONE, w, 0, 0, 0, 0, (int16_t)px, (int16_t)py);
		return x11_sent(ci, why);
	}
	if (x11_is(op, "hidecursor") || x11_is(op, "showcursor")) {
		/* hidecursor|showcursor X WINDOW: XFixes Hide/ShowCursor */
		xcb_window_t w;
		if (n != 3) {
			*why = "x11_syntax";
			return X11_SKIPPED;
		}
		if ((*why = x11_window_ref(ci, &t[2], &w)))
			return X11_SKIPPED;
		int rc = x11_ensure_xfixes(ci, deadline, why);
		if (rc)
			return x11_fail(rc, why);
		if (x11_is(op, "hidecursor"))
			xcb_xfixes_hide_cursor(c, w);
		else
			xcb_xfixes_show_cursor(c, w);
		return x11_sent(ci, why);
	}
	/* log X: record the events and errors read on X from now on */
	(void)deadline;
	if (n != 2) {
		*why = "x11_syntax";
		return X11_SKIPPED;
	}
	x11g.log_mask |= 1u << ci;
	x11g.logged = true;
	return X11_OK;
}

/* ---- killing the X server or its window manager ---- */

/* the X server of $WLFZ_DISPLAY: the Xwayland process whose first
 * argument is the display (wlroots starts it as `Xwayland :N ...`),
 * its parent (the harness's wrapper) and its age, or 0 */
static pid_t x11_server(const char *display, pid_t *ppid, int64_t *age_ms)
{
	DIR *d = opendir("/proc");
	if (!d)
		return 0;
	pid_t found = 0;
	struct dirent *e;
	while (!found && (e = readdir(d))) {
		char *end, path[64], buf[512];
		long pid = strtol(e->d_name, &end, 10);
		if (*end || pid <= 0)
			continue;
		snprintf(path, sizeof path, "/proc/%ld/cmdline", pid);
		int fd = open(path, O_RDONLY | O_CLOEXEC);
		if (fd < 0)
			continue;
		ssize_t n = read(fd, buf, sizeof buf - 1);
		close(fd);
		if (n <= 0)
			continue;          /* a zombie has no command line */
		buf[n] = 0;
		const char *base = strrchr(buf, '/');
		base = base ? base + 1 : buf;
		size_t a0 = strlen(buf);
		if (strcmp(base, "Xwayland") || (ssize_t)a0 + 1 >= n || strcmp(buf + a0 + 1, display))
			continue;
		/* /proc/PID/stat: "PID (comm) S PPID ... STARTTIME(22nd) ..." */
		snprintf(path, sizeof path, "/proc/%ld/stat", pid);
		fd = open(path, O_RDONLY | O_CLOEXEC);
		if (fd < 0)
			continue;
		n = read(fd, buf, sizeof buf - 1);
		close(fd);
		if (n <= 0)
			continue;
		buf[n] = 0;
		char *p = strrchr(buf, ')');
		long long pp = 0, start = -1;
		for (int f = 3; p && *p; f++) {
			p = strchr(p, ' ');
			if (!p)
				break;
			p++;
			if (f == 4)
				pp = strtoll(p, NULL, 10);
			else if (f == 22) {
				start = strtoll(p, NULL, 10);
				break;
			}
		}
		struct timespec ts;
		long hz = sysconf(_SC_CLK_TCK);
		if (start < 0 || hz <= 0 || clock_gettime(CLOCK_BOOTTIME, &ts))
			continue;
		/* not a child Xwayland forked (xkbcomp) before it execs */
		snprintf(path, sizeof path, "/proc/%lld/comm", pp);
		fd = open(path, O_RDONLY | O_CLOEXEC);
		n = fd < 0 ? 0 : read(fd, buf, sizeof buf - 1);
		if (fd >= 0)
			close(fd);
		if (n > 0 && !strncmp(buf, "Xwayland\n", (size_t)n))
			continue;
		*ppid = (pid_t)pp;
		*age_ms = (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000 - start * 1000 / hz;
		found = (pid_t)pid;
	}
	closedir(d);
	return found;
}

/* a line in the harness's Xwayland status file ($WLFZ_XWL_STATUS, see
 * targets/sway/xwl.py): the exit that follows is this program's doing,
 * not an Xwayland crash */
static void x11_note_kill(const char *what, pid_t ppid, pid_t pid)
{
	const char *p = getenv("WLFZ_XWL_STATUS");
	if (!p || !*p)
		return;
	int fd = open(p, O_WRONLY | O_APPEND | O_CLOEXEC);
	if (fd < 0)
		return;
	char line[96];
	int n = snprintf(line, sizeof line, "%s %ld %ld\n", what, (long)ppid, (long)pid);
	if (n > 0 && n < (int)sizeof line && write(fd, line, (size_t)n) < 0)
		n = 0;
	close(fd);
}

/* after the X server died: every connection is gone (their slots free
 * for a new `connect`, their windows' names forgotten); wait (bounded)
 * until the old server is gone and a new one has started */
static void x11_server_gone(const char *display, pid_t old, int64_t deadline)
{
	for (int ci = 0; ci < X11_MAX_CONN; ci++) {
		struct x11_conn *c = &x11g.conn[ci];
		if (!c->used)
			continue;
		x11_mark_dead(ci);
		xcb_disconnect(c->c);
		c->c = NULL;
		c->used = c->dead = false;
		c->cursor_font = XCB_NONE;
		c->shape_checked = c->shape_ok = false;
		c->shape_event = 0;
		c->xfixes_checked = c->xfixes_ok = false;
	}
	x11g.log_mask = 0;
	x11g.nwin = 0;
	x11g.ndnd = 0;
	for (;;) {
		pid_t pp, now;
		int64_t age;
		char path[64];
		snprintf(path, sizeof path, "/proc/%ld/cmdline", (long)old);
		int fd = open(path, O_RDONLY | O_CLOEXEC);
		char b;
		bool old_gone = fd < 0 || read(fd, &b, 1) <= 0;
		if (fd >= 0)
			close(fd);
		if (old_gone && (now = x11_server(display, &pp, &age)) && now != old) {
			x11g.kill_back++;
			return;
		}
		if (x11_now_ms() >= deadline)
			return;
		struct timespec ts = {0, 10 * 1000000};
		nanosleep(&ts, NULL);
	}
}

/* killserver segv|kill: the X server dies, as when Xwayland crashes.
 * Only an X server older than wlroots' restart limit is killed, so that
 * one comes back (else skipped as x11_server_young). */
static enum x11_result x11_killserver(const struct x11_tok *t, int n, int64_t deadline,
				      const char **why)
{
	int sig;
	if (n == 2 && x11_is(&t[1], "segv"))
		sig = SIGSEGV;
	else if (n == 2 && x11_is(&t[1], "kill"))
		sig = SIGKILL;
	else {
		*why = "x11_syntax";
		return X11_SKIPPED;
	}
	const char *d = getenv("WLFZ_DISPLAY");
	if (!d || !*d) {
		*why = "x11_no_display";
		return X11_SKIPPED;
	}
	pid_t ppid, pid;
	int64_t age;
	if (!(pid = x11_server(d, &ppid, &age))) {
		*why = "x11_no_server";
		return X11_SKIPPED;
	}
	if (age < X11_SERVER_MIN_AGE_MS) {
		x11g.kill_young++;
		*why = "x11_server_young";
		return X11_SKIPPED;
	}
	if (kill(pid, sig) < 0) {
		*why = "x11_no_server";
		return X11_SKIPPED;
	}
	/* after the kill: a server that was gone already is not ours to
	 * excuse (the harness reads the file once the client is done) */
	x11_note_kill("kill", ppid, pid);
	x11g.kill_server++;
	x11_server_gone(d, pid, deadline);
	return X11_OK;
}

/* killwm X: XKillClient on the window manager (the owner of WM_S0), as
 * any X client can. The X server and the program's connections live on,
 * without a window manager; Xwayland (-terminate) exits once its last
 * client is gone, and wlroots restarts it: so, as for killserver, only
 * an X server older than the restart limit. */
static enum x11_result x11_killwm(const struct x11_tok *t, int n, int64_t deadline,
				  const char **why)
{
	int ci;
	if (n != 2) {
		*why = "x11_syntax";
		return X11_SKIPPED;
	}
	if ((*why = x11_live_conn(&t[1], &ci)))
		return X11_SKIPPED;
	const char *d = getenv("WLFZ_DISPLAY");
	pid_t ppid, pid;
	int64_t age;
	if (!d || !(pid = x11_server(d, &ppid, &age))) {
		*why = "x11_no_server";
		return X11_SKIPPED;
	}
	if (age < X11_SERVER_MIN_AGE_MS) {
		x11g.kill_young++;
		*why = "x11_server_young";
		return X11_SKIPPED;
	}
	xcb_atom_t wm_s0;
	int rc = x11_atom(ci, "WM_S0", 5, deadline, &wm_s0);
	if (rc)
		return x11_fail(rc, why);
	xcb_get_selection_owner_cookie_t ck = xcb_get_selection_owner(x11g.conn[ci].c, wm_s0);
	xcb_get_selection_owner_reply_t *r;
	rc = x11_wait_reply(ci, ck.sequence, deadline, (void **)&r);
	xcb_window_t owner = r ? r->owner : XCB_WINDOW_NONE;
	free(r);
	if (rc)
		return x11_fail(rc, why);
	if (owner == XCB_WINDOW_NONE) {
		*why = "x11_no_wm";
		return X11_SKIPPED;
	}
	/* before: the KillClient may run even if the round trip below
	 * fails; only an exit with status 0 is excused (xwl.py) */
	x11_note_kill("killwm", ppid, pid);
	xcb_kill_client(x11g.conn[ci].c, owner);
	/* a round trip: the server has run the KillClient */
	rc = x11_roundtrip(ci, deadline);
	if (rc)
		return x11_fail(rc, why);
	x11g.kill_wm++;
	return X11_OK;
}

/* killclient X W: X's XKillClient on the client that created program
 * window W (xkill; a tray or session manager killing a client) */
static enum x11_result x11_killclient(const struct x11_tok *t, int n, int64_t deadline,
				      const char **why)
{
	int ci;
	if (n != 3) {
		*why = "x11_syntax";
		return X11_SKIPPED;
	}
	if ((*why = x11_live_conn(&t[1], &ci)))
		return X11_SKIPPED;
	struct x11_win *v = x11_find_win(&t[2]);
	if (!v) {
		*why = "x11_unknown_name";
		return X11_SKIPPED;
	}
	int vi = v->conn;
	/* its client is gone (and the server may have given the XID to
	 * another client since) */
	if (v->gen != x11g.conn[vi].gen || !x11g.conn[vi].used) {
		*why = "x11_no_conn";
		return X11_SKIPPED;
	}
	xcb_kill_client(x11g.conn[ci].c, v->xid);
	/* a round trip: the server has run the KillClient; when X killed
	 * itself, the connection dying is the expected outcome */
	int rc = x11_roundtrip(ci, deadline);
	if (rc && !(rc == -1 && vi == ci))
		return x11_fail(rc, why);
	/* the victim notices now, not at some later op */
	if (vi != ci && x11g.conn[vi].used && !x11g.conn[vi].dead) {
		rc = x11_roundtrip(vi, deadline);
		if (rc == -2)
			return x11_fail(rc, why);
	}
	x11g.kill_client++;
	return X11_OK;
}

/* reparent W PARENT X Y [by=X] [save]: by default by the connection that
 * created W; by=X: by another client, an embedder (XEmbed, a tray,
 * tabbed), which with `save` first adds W to its save-set, so that W
 * goes back to the root and is mapped when the embedder's connection
 * closes */
static enum x11_result x11_reparent(struct x11_tok *t, int n, const char **why)
{
	int ci = -1;
	bool save = false;
	int64_t px, py;
	xcb_window_t p;
	if (n < 5 || !x11_num(&t[3], -32768, 32767, &px) || !x11_num(&t[4], -32768, 32767, &py)) {
		*why = "x11_syntax";
		return X11_SKIPPED;
	}
	for (int i = 5; i < n; i++) {
		struct x11_tok r;
		if (x11_prefix(&t[i], "by=", &r) && ci < 0) {
			if ((*why = x11_live_conn(&r, &ci)))
				return X11_SKIPPED;
		} else if (x11_is(&t[i], "save") && !save) {
			save = true;
		} else {
			*why = "x11_syntax";
			return X11_SKIPPED;
		}
	}
	if (save && ci < 0) {
		*why = "x11_syntax";
		return X11_SKIPPED;
	}
	xcb_window_t w;
	if (ci < 0) {
		if ((*why = x11_owner(&t[1], &ci, &w)))
			return X11_SKIPPED;
	} else {
		struct x11_win *fw = x11_find_win(&t[1]);
		if (!fw) {
			*why = "x11_unknown_name";
			return X11_SKIPPED;
		}
		w = fw->xid;
	}
	if ((*why = x11_window_ref(ci, &t[2], &p)))
		return X11_SKIPPED;
	xcb_connection_t *c = x11g.conn[ci].c;
	if (save)
		xcb_change_save_set(c, XCB_SET_MODE_INSERT, w);
	xcb_reparent_window(c, w, p, (int16_t)px, (int16_t)py);
	return x11_sent(ci, why);
}

enum x11_result x11_exec(const char *cmd, size_t len, int64_t deadline, const char **why)
{
	struct x11_tok t[X11_MAX_TOK];
	*why = NULL;
	x11g.used = true;
	int n = x11_tokenize(cmd, len, t, X11_MAX_TOK);
	if (n < 2) {
		*why = "x11_syntax";
		return X11_SKIPPED;
	}
	const struct x11_tok *op = &t[0];
	int ci;
	xcb_window_t w;

	if (x11_is(op, "killserver"))
		return x11_killserver(t, n, deadline, why);
	if (x11_is(op, "killwm"))
		return x11_killwm(t, n, deadline, why);
	if (x11_is(op, "killclient"))
		return x11_killclient(t, n, deadline, why);
	if (x11_is(op, "reparent"))
		return x11_reparent(t, n, why);

	if (x11_is(op, "connect") || x11_is(op, "disconnect") || x11_is(op, "sync")) {
		ci = x11_conn_index(&t[1]);
		if (ci < 0 || n != 2) {
			*why = "x11_syntax";
			return X11_SKIPPED;
		}
		if (x11_is(op, "connect"))
			return x11_connect(ci, deadline, why);
		if (!x11g.conn[ci].used) {
			*why = "x11_no_conn";
			return X11_SKIPPED;
		}
		if (x11_is(op, "disconnect")) {
			x11_free_conn(ci);
			return X11_OK;
		}
		if (x11g.conn[ci].dead) {
			*why = "x11_conn_dead";
			return X11_SKIPPED;
		}
		return x11_sync(ci, deadline, why);
	}
	if (x11_is(op, "create"))
		return x11_create(t, n, deadline, why);
	if (x11_is(op, "msg"))
		return x11_msg(t, n, deadline, why);
	if (x11_is(op, "grab"))
		return x11_grab(t, n, deadline, why);
	if (x11_is(op, "dndtarget"))
		return x11_dndtarget(t, n, deadline, why);
	if (x11_is(op, "ungrab") || x11_is(op, "select") || x11_is(op, "warp") || x11_is(op, "log") ||
	    x11_is(op, "hidecursor") || x11_is(op, "showcursor"))
		return x11_conn_op(op, t, n, deadline, why);
	if (x11_is(op, "selown")) {
		/* selown X SELECTION WIN|none [data=N] [incr] [stall=K|exit=K] */
		xcb_atom_t sel;
		int64_t size = -1, stall = -1, ex = -1;
		bool incr = false;
		struct x11_tok r;
		for (int i = 4; i < n; i++) {
			if (x11_prefix(&t[i], "data=", &r) && size < 0 &&
			    x11_num(&r, 0, X11_SEL_MAX, &size))
				continue;
			if (x11_is(&t[i], "incr") && !incr) {
				incr = true;
				continue;
			}
			if (x11_prefix(&t[i], "stall=", &r) && stall < 0 && ex < 0 &&
			    x11_num(&r, 0, X11_SEL_STOP_MAX, &stall))
				continue;
			if (x11_prefix(&t[i], "exit=", &r) && stall < 0 && ex < 0 &&
			    x11_num(&r, 0, X11_SEL_STOP_MAX, &ex))
				continue;
			n = -1;
			break;
		}
		if (n < 4 || ((incr || stall >= 0 || ex >= 0) && size < 0)) {
			*why = "x11_syntax";
			return X11_SKIPPED;
		}
		if ((*why = x11_live_conn(&t[1], &ci)) || (*why = x11_window_ref(ci, &t[3], &w)))
			return X11_SKIPPED;
		int rc = x11_atom(ci, t[2].s, t[2].n, deadline, &sel);
		if (rc)
			return x11_fail(rc, why);
		/* data=N: this connection answers requests for SEL on WIN */
		x11_selown_drop(ci, XCB_WINDOW_NONE, sel);
		int owner = -1;
		if (x11g.xcheck) {
			/* whoever owned SEL doesn't now */
			for (int i = 0; i < x11g.nowners; i++)
				if (x11g.owners[i].sel == sel)
					x11g.owners[i].owned = false;
			if (w != XCB_WINDOW_NONE && x11g.nowners >= X11_MAX_OWNERS)
				x11g.owners_full = true;        /* untracked: no checks */
			else if (w != XCB_WINDOW_NONE) {
				owner = x11g.nowners++;
				x11g.owners[owner] = (struct x11_owner){
					.conn = ci, .gen = x11g.conn[ci].gen, .win = w, .sel = sel,
					.size = (uint32_t)(size > 0 ? size : 0), .data = size >= 0,
					.stops = stall >= 0 || ex >= 0, .owned = true};
			}
		}
		if (size >= 0 && w != XCB_WINDOW_NONE && x11g.nselown < X11_MAX_SELOWN)
			x11g.selown[x11g.nselown++] = (struct x11_selown){
				.conn = ci, .win = w, .sel = sel, .size = (uint32_t)size, .incr = incr,
				.stall = (int)stall, .exit = (int)ex, .owner = owner};
		xcb_set_selection_owner(x11g.conn[ci].c, w, sel, XCB_CURRENT_TIME);
		return x11_sent(ci, why);
	}

	/* the rest operate on a window and use the connection that created it */
	if ((*why = x11_owner(&t[1], &ci, &w)))
		return X11_SKIPPED;
	xcb_connection_t *c = x11g.conn[ci].c;
	if (x11_is(op, "map") || x11_is(op, "unmap") || x11_is(op, "destroy")) {
		if (n != 2) {
			*why = "x11_syntax";
			return X11_SKIPPED;
		}
		if (x11_is(op, "map"))
			xcb_map_window(c, w);
		else if (x11_is(op, "unmap"))
			xcb_unmap_window(c, w);
		else {
			xcb_destroy_window(c, w);
			x11_owners_destroyed(ci, w);
			x11_dnd_drop(-1, w);
		}
		return x11_sent(ci, why);
	}
	if (x11_is(op, "cursor"))
		return x11_cursor(ci, w, t + 2, n - 2, why);
	if (x11_is(op, "shape"))
		return x11_shape(ci, w, t + 2, n - 2, deadline, why);
	if (x11_is(op, "attr")) {
		/* attr W or=0|1: ChangeWindowAttributes override-redirect, as
		 * toolkits do on an unmapped window before mapping it as a
		 * popup (or back as a managed window) */
		struct x11_tok r;
		int64_t v;
		if (n != 3 || !x11_prefix(&t[2], "or=", &r) || !x11_num(&r, 0, 1, &v)) {
			*why = "x11_syntax";
			return X11_SKIPPED;
		}
		uint32_t val = (uint32_t)v;
		xcb_change_window_attributes(c, w, XCB_CW_OVERRIDE_REDIRECT, &val);
		return x11_sent(ci, why);
	}
	if (x11_is(op, "configure"))
		return x11_configure(ci, w, t + 2, n - 2, why);
	if (x11_is(op, "prop"))
		return x11_prop(ci, w, t + 2, n - 2, deadline, why);
	if (x11_is(op, "delprop")) {
		xcb_atom_t a;
		if (n != 3) {
			*why = "x11_syntax";
			return X11_SKIPPED;
		}
		int rc = x11_atom(ci, t[2].s, t[2].n, deadline, &a);
		if (rc)
			return x11_fail(rc, why);
		xcb_delete_property(c, w, a);
		return x11_sent(ci, why);
	}
	if (x11_is(op, "getprop")) {
		if (n != 3) {
			*why = "x11_syntax";
			return X11_SKIPPED;
		}
		return x11_getprop(ci, w, &t[1], &t[2], deadline, why);
	}
	if (x11_is(op, "getgeom")) {
		if (n != 2) {
			*why = "x11_syntax";
			return X11_SKIPPED;
		}
		return x11_getgeom(ci, w, &t[1], deadline, why);
	}
	if (x11_is(op, "focus")) {
		/* focus W [revert=none|pointer|parent] */
		uint8_t revert = XCB_INPUT_FOCUS_POINTER_ROOT;
		struct x11_tok r;
		bool ok = n == 2;
		if (n == 3 && x11_prefix(&t[2], "revert=", &r)) {
			ok = true;
			if (x11_is(&r, "none"))
				revert = XCB_INPUT_FOCUS_NONE;
			else if (x11_is(&r, "parent"))
				revert = XCB_INPUT_FOCUS_PARENT;
			else if (!x11_is(&r, "pointer"))
				ok = false;
		}
		if (!ok) {
			*why = "x11_syntax";
			return X11_SKIPPED;
		}
		xcb_set_input_focus(c, revert, w, XCB_CURRENT_TIME);
		return x11_sent(ci, why);
	}
	if (x11_is(op, "convsel")) {
		/* convsel WIN SELECTION TARGET PROP */
		xcb_atom_t a[3];
		if (n != 5) {
			*why = "x11_syntax";
			return X11_SKIPPED;
		}
		for (int i = 0; i < 3; i++) {
			int rc = x11_atom(ci, t[2 + i].s, t[2 + i].n, deadline, &a[i]);
			if (rc)
				return x11_fail(rc, why);
		}
		xcb_convert_selection(c, w, a[0], a[1], a[2], XCB_CURRENT_TIME);
		return x11_sent(ci, why);
	}
	*why = "x11_syntax";
	return X11_SKIPPED;
}

void x11_program_begin(void)
{
	for (int i = 0; i < x11g.natoms; i++)
		free(x11g.atoms[i].name);
	memset(&x11g, 0, sizeof x11g);
}

void x11_program_end(int64_t deadline)
{
	/* like the implicit Wayland sync: let the server process everything
	 * this program sent before we hang up */
	for (int ci = 0; ci < X11_MAX_CONN; ci++) {
		struct x11_conn *c = &x11g.conn[ci];
		if (!c->used)
			continue;
		if (!c->dead && x11_roundtrip(ci, deadline) == 0)
			x11_drain(ci, deadline);
		xcb_disconnect(c->c);
		c->c = NULL;
		c->used = false;
	}
}

bool x11_used(void)
{
	return x11g.used;
}

void x11_xfer_enable(void)
{
	x11g.xcheck = true;
	x11g.xwin_base = -2;
}

/* read and serve the events of every live connection, without waiting:
 * owners keep answering while the program's readers drain */
void x11_xfer_pump(int64_t deadline)
{
	for (int ci = 0; ci < X11_MAX_CONN; ci++)
		if (x11g.conn[ci].used && !x11g.conn[ci].dead)
			x11_drain(ci, deadline);
}

bool x11_xfer_owner(int id, bool *intact, int64_t *gone_ms)
{
	if (id < 0 || id >= x11g.nowners)
		return false;
	const struct x11_owner *o = &x11g.owners[id];
	/* it answers in full, owns the selection, its connection and windows
	 * are as they were, and the X server and its WM were not killed */
	*intact = o->data && !o->stops && o->owned && !o->gone && !o->disturbed &&
		  !x11g.kill_server && !x11g.kill_wm && !x11g.kill_client;
	*gone_ms = o->gone && o->gone_owned ? o->gone_ms : -1;
	return true;
}

int64_t x11_xfer_all_gone(void)
{
	/* when every owner is gone and none had been replaced with a request
	 * of the WM unfinished (a reader may still wait for that one): the
	 * newest time one went away owning the selection, else -1. An owner
	 * may also go before it reads the WM's request. */
	int64_t last = -1;
	for (int i = 0; i < x11g.nowners; i++) {
		const struct x11_owner *o = &x11g.owners[i];
		if (!o->gone || (!o->gone_owned && o->unfinished))
			return -1;
		if (o->gone_owned && o->gone_ms > last)
			last = o->gone_ms;
	}
	return last;
}

bool x11_xfer_orphaned(void)
{
	/* an owner lost the selection (it gave it up, or another client took
	 * it) with a request of the WM it had not finished: nothing in the X
	 * protocol ends that request */
	for (int i = 0; i < x11g.nowners; i++) {
		const struct x11_owner *o = &x11g.owners[i];
		if (!o->gone_owned && o->unfinished && (!o->owned || o->gone))
			return true;
	}
	return false;
}

bool x11_xfer_full(void)
{
	return x11g.owners_full;
}

/* ask the X server who owns each tracked owner's selection: an owner
 * whose window went away by another hand (destroyed with a parent of
 * another client's, by that client or its exit) or whose selection was
 * taken lost it, though nothing the program did on its connection says
 * so */
void x11_xfer_refresh(int64_t deadline)
{
	if (!x11g.xcheck || !x11g.nowners)
		return;
	int ci = 0;
	while (ci < X11_MAX_CONN && (!x11g.conn[ci].used || x11g.conn[ci].dead))
		ci++;
	if (ci == X11_MAX_CONN)
		return;
	xcb_connection_t *c = x11g.conn[ci].c;
	unsigned int seq[X11_MAX_OWNERS];
	for (int i = 0; i < x11g.nowners; i++)
		seq[i] = xcb_get_selection_owner(c, x11g.owners[i].sel).sequence;
	for (int i = 0; i < x11g.nowners; i++) {
		struct x11_owner *o = &x11g.owners[i];
		xcb_get_selection_owner_reply_t *r = x11_reply_by(c, seq[i], deadline);
		if (r && !o->gone && o->owned && r->owner != o->win) {
			o->owned = false;
			o->disturbed = true;
		}
		free(r);
	}
}

bool x11_xfer_server_changed(void)
{
	return x11g.kill_server || x11g.kill_wm;
}

int x11_xfer_base(void)
{
	return x11g.xwin_base;
}

void x11_xfer_displace(const char *sel)
{
	/* a Wayland client set the selection: the WM takes it on the X side */
	if (!x11g.xcheck)
		return;
	for (int i = 0; i < x11g.nowners; i++) {
		struct x11_owner *o = &x11g.owners[i];
		int ci = o->conn;
		if (o->gone || !x11g.conn[ci].used || x11g.conn[ci].dead)
			continue;
		char a[40];
		x11_atom_name(ci, o->sel, x11_now_ms() + 200, a, sizeof a);
		if (!strcmp(a, sel))
			o->owned = false;
	}
}

void x11_result_json(char *buf, size_t size)
{
	size_t o = 0;
#define X11_PUT(...) do { \
		int r_ = snprintf(buf + o, o < size ? size - o : 0, __VA_ARGS__); \
		if (r_ > 0) o += (size_t)r_; \
	} while (0)
	if (!size)
		return;
	X11_PUT("{\"errors\": %u, \"events\": {", x11g.errors);
	for (int i = 0; i < x11g.nkeys; i++)
		X11_PUT("%s\"%s\": %u", i ? ", " : "", x11g.keys[i].name, x11g.keys[i].n);
	X11_PUT("}, \"connected\": [");
	bool first = true;
	for (int ci = 0; ci < X11_MAX_CONN; ci++)
		if (x11g.connected_mask & (1u << ci)) {
			X11_PUT("%s\"x%d\"", first ? "" : ", ", ci);
			first = false;
		}
	X11_PUT("], \"dead\": [");
	first = true;
	for (int ci = 0; ci < X11_MAX_CONN; ci++)
		if (x11g.dead_mask & (1u << ci)) {
			X11_PUT("%s\"x%d\"", first ? "" : ", ", ci);
			first = false;
		}
	X11_PUT("], \"read\": {");
	for (int i = 0; i < x11g.nreads; i++)
		X11_PUT("%s\"%s\": \"%s\"", i ? ", " : "", x11g.reads[i].key, x11g.reads[i].val);
	X11_PUT("}, \"no_wm\": [");
	first = true;
	for (int ci = 0; ci < X11_MAX_CONN; ci++)
		if (x11g.no_wm_mask & (1u << ci)) {
			X11_PUT("%s\"x%d\"", first ? "" : ", ", ci);
			first = false;
		}
	X11_PUT("]");
	/* only for programs whose selection owners answered (stalled and
	 * exited only for those with stall= / exit= owners that stopped) */
	if (x11g.sel_answered || x11g.sel_refused || x11g.sel_stalled || x11g.sel_exited) {
		X11_PUT(", \"sel\": {\"answered\": %u, \"refused\": %u, \"bytes\": %llu",
			x11g.sel_answered, x11g.sel_refused, (unsigned long long)x11g.sel_bytes);
		if (x11g.sel_stalled || x11g.sel_exited)
			X11_PUT(", \"stalled\": %u, \"exited\": %u", x11g.sel_stalled,
				x11g.sel_exited);
		X11_PUT("}");
	}
	/* only for programs whose XDnD targets answered */
	if (x11g.dnd_enter || x11g.dnd_position || x11g.dnd_status || x11g.dnd_drop ||
	    x11g.dnd_finished)
		X11_PUT(", \"dnd\": {\"enter\": %u, \"position\": %u, \"status\": %u, "
			"\"drop\": %u, \"finished\": %u}",
			x11g.dnd_enter, x11g.dnd_position, x11g.dnd_status,
			x11g.dnd_drop, x11g.dnd_finished);
	/* only for programs that used killserver / killwm / killclient */
	if (x11g.kill_server || x11g.kill_wm || x11g.kill_young || x11g.kill_client)
		X11_PUT(", \"kill\": {\"server\": %u, \"wm\": %u, \"young\": %u, \"back\": %u, "
			"\"client\": %u}",
			x11g.kill_server, x11g.kill_wm, x11g.kill_young, x11g.kill_back,
			x11g.kill_client);
	/* only for programs that used `x11 log`: others' results stay as they were */
	if (x11g.logged) {
		X11_PUT(", \"log\": [");
		for (int i = 0; i < x11g.nlog; i++)
			X11_PUT("%s\"%s\"", i ? ", " : "", x11g.log[i]);
		X11_PUT("]");
		if (x11g.log_dropped)
			X11_PUT(", \"log_dropped\": %d", x11g.log_dropped);
	}
	X11_PUT("}");
#undef X11_PUT
	if (o >= size) {
		/* cut: still valid JSON */
		snprintf(buf, size, "{\"truncated\": true}");
	}
}

#endif /* WLFZ_X11 */

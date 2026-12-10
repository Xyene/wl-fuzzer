/* wlfz-client: Wayland program interpreter for wl-fuzzer. */
#ifndef WLFZ_H
#define WLFZ_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include "wlfz_meta.h"

#define MAX_CLIENTS 4
#define MAX_OPS 4096
#define MAX_LIVE_OBJS 2048
#define MAX_SHM_ONE (16u << 20)
#define MAX_SHM_TOTAL (64u << 20)
#define MAX_SEND_BYTES (1 << 20)  /* sendsize: per send fd */
#define PROGRAM_TIMEOUT_MS 5000
#define ROUNDTRIP_TIMEOUT_MS 2000
#define MAX_TOKEN_BYTES 65536
#define MAX_ARGS 20             /* WL_CLOSURE_MAX_ARGS */
#define MAX_FDS_MSG 28
#define MAX_PIXELS 16           /* pixel: points per op */
#define PIXEL_SETTLE_MS 500     /* pixel: how long to wait for a match */
#define RAW_ID_BASE 0x00f00000u

enum exit_code {
	EXIT_OK = 0, EXIT_PIXEL = 1, EXIT_PARSE = 2, EXIT_CONNECT = 3, EXIT_INTERNAL = 4, EXIT_TIMEOUT = 5,
};

enum op_kind {
	OP_CONNECT, OP_DISCONNECT, OP_BIND, OP_REQ, OP_RAWREQ, OP_RAW,
	OP_ROUNDTRIP, OP_DISPATCH, OP_CTL, OP_WAIT, OP_X11, OP_NAME, OP_SENDSIZE,
	OP_DRAIN, OP_XFERCHECK, OP_MARK, OP_PIXEL,
};

/* pixel: a point of an output capture */
struct pixel_point {
	int32_t x, y;           /* negative: from the right or bottom edge */
	uint32_t want, got;     /* RRGGBB */
	bool in_range;
};

/* token prefix */
enum arg_kind { A_INT, A_UINT, A_FIXED, A_STR, A_ARRAY, A_OBJ, A_NEWID, A_FD };

/* where the value comes from */
enum val_src {
	V_LIT,          /* literal number / string / array / name */
	V_NULL,         /* s:null, o:null */
	V_SERIAL,       /* $serial */
	V_EV,           /* $ev:NAME.EVENT.IDX */
	V_NEWOBJ,       /* o:$new:IFACE:K */
	V_RAWID,        /* o:#1234 */
	V_KEYMAP_SIZE,  /* u:$keymap_size (extension) */
};

enum fd_kind {
	FD_SHM, FD_SHM_RO, FD_UDMABUF, FD_KEYMAP, FD_DEVNULL, FD_PIPE_R, FD_PIPE_W, FD_CLOSED,
	FD_LISTEN_SOCK, FD_PIPE_W_SLOW,
};

enum shm_pat {
	SHM_PAT_NONE,
	SHM_PAT_SOLID,
	SHM_PAT_QUAD,
	SHM_PAT_CHECKER,
};

struct arg {
	enum arg_kind kind;
	enum val_src src;
	uint32_t num;           /* i/u/f literal (f stored as wl_fixed raw) */
	char *str;              /* string bytes (s), name (o/new/$ev obj), $new iface */
	size_t len;             /* string/array length */
	uint8_t *data;          /* array bytes */
	char *ev_event;         /* $ev event name */
	int ev_idx;             /* $ev arg index / $new K */
	bool once;              /* $ev!: each event value may be used once */
	char *new_iface;        /* new:NAME:IFACE:VER */
	uint32_t new_ver;
	enum fd_kind fdk;
	uint32_t fd_size;
	uint8_t fd_byte;
	enum shm_pat fd_pat;
	uint32_t fd_w, fd_h;
	uint32_t fd_cell;
	uint32_t fd_colors[4];
};

struct op {
	enum op_kind kind;
	int line;               /* 1-based source line */
	int client;             /* connect/disconnect/bind/raw/roundtrip/dispatch */
	char *name;             /* bind NAME, req/rawreq target name */
	int raw_target_id;      /* rawreq cN#ID form: id, else -1 */
	char *iface;            /* bind */
	int k;                  /* bind @K */
	uint32_t ver;           /* bind */
	bool bang;              /* bind!; sendsize hold */
	bool sec;               /* connect cN sec */
	char *reqname;          /* req */
	uint32_t opcode;        /* rawreq */
	struct arg *args;
	int nargs;
	uint8_t *bytes;         /* raw hex / ctl command / x11 sub-command */
	size_t nbytes;
	int ms;                 /* wait; sendsize BYTES */
	struct pixel_point *px; /* pixel; k: the output */
	int npx;
};

struct program {
	const char *path;
	struct op *ops;
	int nops;
	char *error;            /* parse error message, NULL if ok */
};

/* parse.c */
const char *udmabuf_dev_path(void);
int parse_program(const char *path, struct program *p);
int parse_op_line(const char *line, int lineno, struct op *out, bool *empty,
		  char *err, size_t errcap);
void free_op(struct op *op);
void free_program(struct program *p);

/* util */
const struct wlfz_iface_meta *meta_lookup(const char *name);
int64_t now_ms(void);

/* run.c */
struct run_opts {
	bool trace;
	FILE *result;
	const char *policy_path;     /* ctl policy file, NULL: none */
	bool checkpoint;             /* --checkpoint: pause before hanging up */
	bool interactive;            /* --interactive: read ops from stdin, stream stdout */
};
/* returns exit code contribution (0, 3, 4, 5) */
int run_program(const struct program *p, const struct run_opts *o);
int run_interactive(const struct run_opts *o);
void run_global_init(const struct run_opts *o);

/* pixel.c */
const char *pixel_grab(int output, struct pixel_point *pt, int npt, int64_t deadline);

/* json.c */
struct jbuf { char *s; size_t len, cap; };
void jb_init(struct jbuf *b);
void jb_free(struct jbuf *b);
void jb_raw(struct jbuf *b, const char *s);
void jb_fmt(struct jbuf *b, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
void jb_str(struct jbuf *b, const char *s, size_t n);   /* quoted JSON string */
void jb_cstr(struct jbuf *b, const char *s);             /* NULL -> null */


#endif

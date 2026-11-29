/*
 * wlfz-testclient: tiny standalone xdg_toplevel client used to validate the
 * harness before the real wlfz-client exists.
 *
 *   wlfz-testclient [--result FILE] SPEC...
 *
 * Each SPEC is either a file of key=value lines or a literal key=value:
 *   title_pre=STR   xdg_toplevel.set_title before the initial commit
 *   scale=N         wl_surface.set_buffer_scale(N) before the initial commit
 *   map=0|1         ack configure, attach a 64x64 shm buffer, commit (default 1)
 *   title_post=STR  set_title (+commit) after mapping
 *   hold_ms=N       keep the connection open N ms before exiting (default 50)
 * Exit codes follow wlfz-client: 0 ok, 3 could not connect / connection
 * died, 4 internal error. --result writes one JSON line (subset of the
 * wlfz-client result schema).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>
#include <wayland-client.h>
#include "xdg-shell-client-protocol.h"

static struct wl_compositor *compositor;
static struct wl_shm *shm;
static struct xdg_wm_base *wm_base;
static uint32_t configure_serial;
static bool configured;
static int events;

static char *title_pre, *title_post;
static int scale = 0, map = 1, hold_ms = 50;

static void wm_ping(void *d, struct xdg_wm_base *b, uint32_t serial) {
	events++;
	xdg_wm_base_pong(b, serial);
}
static const struct xdg_wm_base_listener wm_listener = {.ping = wm_ping};

static void reg_global(void *d, struct wl_registry *r, uint32_t name,
		const char *iface, uint32_t ver) {
	events++;
	if (strcmp(iface, wl_compositor_interface.name) == 0) {
		compositor = wl_registry_bind(r, name, &wl_compositor_interface, ver < 4 ? ver : 4);
	} else if (strcmp(iface, wl_shm_interface.name) == 0) {
		shm = wl_registry_bind(r, name, &wl_shm_interface, 1);
	} else if (strcmp(iface, xdg_wm_base_interface.name) == 0) {
		wm_base = wl_registry_bind(r, name, &xdg_wm_base_interface, 1);
		xdg_wm_base_add_listener(wm_base, &wm_listener, NULL);
	}
}
static void reg_remove(void *d, struct wl_registry *r, uint32_t name) {}
static const struct wl_registry_listener reg_listener = {reg_global, reg_remove};

static void xs_configure(void *d, struct xdg_surface *s, uint32_t serial) {
	events++;
	configure_serial = serial;
	configured = true;
}
static const struct xdg_surface_listener xs_listener = {.configure = xs_configure};

static void tl_configure(void *d, struct xdg_toplevel *t, int32_t w, int32_t h,
		struct wl_array *states) {
	events++;
}
static void tl_close(void *d, struct xdg_toplevel *t) {
	events++;
}
static const struct xdg_toplevel_listener tl_listener = {.configure = tl_configure, .close = tl_close};

static void set_kv(const char *kv) {
	const char *eq = strchr(kv, '=');
	if (!eq) {
		return;
	}
	size_t kl = eq - kv;
	const char *v = eq + 1;
	if (kl == 9 && !strncmp(kv, "title_pre", kl)) {
		title_pre = strdup(v);
	} else if (kl == 10 && !strncmp(kv, "title_post", kl)) {
		title_post = strdup(v);
	} else if (kl == 5 && !strncmp(kv, "scale", kl)) {
		scale = atoi(v);
	} else if (kl == 3 && !strncmp(kv, "map", kl)) {
		map = atoi(v);
	} else if (kl == 7 && !strncmp(kv, "hold_ms", kl)) {
		hold_ms = atoi(v);
	}
}

static void load_spec(const char *arg) {
	FILE *f = strchr(arg, '=') ? NULL : fopen(arg, "r");
	if (!f) {
		set_kv(arg);
		return;
	}
	char line[1024];
	while (fgets(line, sizeof(line), f)) {
		line[strcspn(line, "\r\n")] = 0;
		if (line[0] && line[0] != '#') {
			set_kv(line);
		}
	}
	fclose(f);
}

static struct wl_buffer *make_buffer(int w, int h) {
	int stride = w * 4, size = stride * h;
	int fd = memfd_create("wlfz-testclient", MFD_CLOEXEC);
	if (fd < 0 || ftruncate(fd, size) < 0) {
		return NULL;
	}
	uint32_t *px = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (px == MAP_FAILED) {
		close(fd);
		return NULL;
	}
	for (int i = 0; i < w * h; i++) {
		px[i] = 0xff3366cc;
	}
	munmap(px, size);
	struct wl_shm_pool *pool = wl_shm_create_pool(shm, fd, size);
	struct wl_buffer *b = wl_shm_pool_create_buffer(pool, 0, w, h, stride, WL_SHM_FORMAT_XRGB8888);
	wl_shm_pool_destroy(pool);
	close(fd);
	return b;
}

static long now_ms(void) {
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

static int wait_configure(struct wl_display *dpy) {
	configured = false;
	while (!configured) {
		if (wl_display_dispatch(dpy) < 0) {
			return -1;
		}
	}
	return 0;
}

int main(int argc, char **argv) {
	const char *result = NULL, *prog = "";
	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--result") && i + 1 < argc) {
			result = argv[++i];
		} else if (!strcmp(argv[i], "--trace")) {
			continue;
		} else {
			prog = argv[i];
			load_spec(argv[i]);
		}
	}
	long t0 = now_ms();
	int rc = 0, ops = 0;
	bool connect_failed = false;
	struct wl_display *dpy = wl_display_connect(NULL);
	if (!dpy) {
		connect_failed = true;
		rc = 3;
		goto out;
	}
	struct wl_registry *reg = wl_display_get_registry(dpy);
	wl_registry_add_listener(reg, &reg_listener, NULL);
	if (wl_display_roundtrip(dpy) < 0 || !compositor || !shm || !wm_base) {
		rc = compositor ? 3 : 4;
		goto out;
	}
	struct wl_surface *surf = wl_compositor_create_surface(compositor);
	struct xdg_surface *xs = xdg_wm_base_get_xdg_surface(wm_base, surf);
	xdg_surface_add_listener(xs, &xs_listener, NULL);
	struct xdg_toplevel *tl = xdg_surface_get_toplevel(xs);
	xdg_toplevel_add_listener(tl, &tl_listener, NULL);
	ops += 3;
	if (title_pre) {
		xdg_toplevel_set_title(tl, title_pre);
		ops++;
	}
	if (scale) {
		wl_surface_set_buffer_scale(surf, scale);
		ops++;
	}
	wl_surface_commit(surf);
	ops++;
	if (wait_configure(dpy) < 0) {
		rc = 3;
		goto out;
	}
	if (map) {
		xdg_surface_ack_configure(xs, configure_serial);
		struct wl_buffer *buf = make_buffer(64, 64);
		if (!buf) {
			rc = 4;
			goto out;
		}
		wl_surface_attach(surf, buf, 0, 0);
		wl_surface_damage_buffer(surf, 0, 0, 64, 64);
		wl_surface_commit(surf);
		ops += 4;
		if (wl_display_roundtrip(dpy) < 0) {
			rc = 3;
			goto out;
		}
		if (title_post) {
			xdg_toplevel_set_title(tl, title_post);
			wl_surface_commit(surf);
			ops += 2;
			if (wl_display_roundtrip(dpy) < 0) {
				rc = 3;
				goto out;
			}
		}
	}
	long end = now_ms() + hold_ms;
	while (now_ms() < end) {
		struct pollfd pfd = {.fd = wl_display_get_fd(dpy), .events = POLLIN};
		wl_display_flush(dpy);
		if (poll(&pfd, 1, (int)(end - now_ms())) > 0 && wl_display_dispatch(dpy) < 0) {
			rc = 3;
			break;
		}
	}
out:;
	int perr = dpy ? wl_display_get_error(dpy) : 0;
	if (rc == 3 && perr == EPROTO) {
		rc = 0; /* protocol errors are a normal outcome */
	}
	if (dpy) {
		wl_display_disconnect(dpy);
	}
	if (result) {
		FILE *f = fopen(result, "a");
		if (f) {
			fprintf(f, "{\"program\": \"%s\", \"ops_total\": %d, \"ops_executed\": %d, "
				"\"skipped\": [], \"degraded\": [], \"protocol_errors\": %s, "
				"\"events_received\": %d, \"timeout\": false, \"connect_failed\": %s, "
				"\"elapsed_ms\": %ld, \"testclient\": true}\n",
				prog, ops, ops, perr == EPROTO ? "[{\"client\": \"c0\"}]" : "[]",
				events, connect_failed ? "true" : "false", now_ms() - t0);
			fclose(f);
		}
	}
	return rc;
}

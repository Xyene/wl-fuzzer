/* `pixel`: read an output back with zwlr_screencopy_v1, on a connection of
 * its own, so that the program's clients and their events are not touched. */
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <wayland-client.h>
#include "wlfz.h"

extern const struct wl_interface wlfz_zwlr_screencopy_manager_v1_interface;
extern const struct wl_interface wlfz_zwlr_screencopy_frame_v1_interface;

enum { MANAGER_CAPTURE_OUTPUT = 0 };
enum { FRAME_COPY = 0 };

struct grab {
	struct wl_shm *shm;
	struct wl_output *output;
	struct wl_proxy *manager;
	int want_output, noutputs;
	bool synced;
	bool have_buffer, ready, failed, y_invert;
	uint32_t format, w, h, stride;
};

static void reg_global(void *data, struct wl_registry *reg, uint32_t name,
		       const char *iface, uint32_t version)
{
	struct grab *g = data;
	if (!strcmp(iface, "wl_shm")) {
		g->shm = wl_registry_bind(reg, name, &wl_shm_interface, 1);
	} else if (!strcmp(iface, "wl_output")) {
		if (g->noutputs++ == g->want_output)
			g->output = wl_registry_bind(reg, name, &wl_output_interface, 1);
	} else if (!strcmp(iface, "zwlr_screencopy_manager_v1")) {
		g->manager = wl_registry_bind(reg, name,
			&wlfz_zwlr_screencopy_manager_v1_interface, 1);
	}
}

static void reg_global_remove(void *data, struct wl_registry *reg, uint32_t name)
{
}

static const struct wl_registry_listener reg_listener = {
	.global = reg_global,
	.global_remove = reg_global_remove,
};

static void sync_done(void *data, struct wl_callback *cb, uint32_t serial)
{
	((struct grab *)data)->synced = true;
}

static const struct wl_callback_listener sync_listener = { .done = sync_done };

static void frame_buffer(void *data, struct wl_proxy *frame, uint32_t format,
			 uint32_t w, uint32_t h, uint32_t stride)
{
	struct grab *g = data;
	g->format = format;
	g->w = w;
	g->h = h;
	g->stride = stride;
	g->have_buffer = true;
}

static void frame_flags(void *data, struct wl_proxy *frame, uint32_t flags)
{
	((struct grab *)data)->y_invert = flags & 1;
}

static void frame_ready(void *data, struct wl_proxy *frame, uint32_t hi, uint32_t lo,
			uint32_t nsec)
{
	((struct grab *)data)->ready = true;
}

static void frame_failed(void *data, struct wl_proxy *frame)
{
	((struct grab *)data)->failed = true;
}

/* the version 1 events, in protocol order */
static const struct {
	void (*buffer)(void *, struct wl_proxy *, uint32_t, uint32_t, uint32_t, uint32_t);
	void (*flags)(void *, struct wl_proxy *, uint32_t);
	void (*ready)(void *, struct wl_proxy *, uint32_t, uint32_t, uint32_t);
	void (*failed)(void *, struct wl_proxy *);
} frame_listener = { frame_buffer, frame_flags, frame_ready, frame_failed };

/* dispatch until *flag or *fail, or the deadline */
static bool wait_flag(struct wl_display *d, const bool *flag, const bool *fail, int64_t deadline)
{
	for (;;) {
		while (wl_display_prepare_read(d) != 0)
			if (wl_display_dispatch_pending(d) < 0)
				return false;
		if (*flag || *fail) {
			wl_display_cancel_read(d);
			return *flag;
		}
		wl_display_flush(d);
		int64_t left = deadline - now_ms();
		struct pollfd p = { .fd = wl_display_get_fd(d), .events = POLLIN };
		if (left <= 0 || poll(&p, 1, (int)left) <= 0) {
			wl_display_cancel_read(d);
			if (left > 0 && errno == EINTR)
				continue;
			return false;
		}
		if (wl_display_read_events(d) < 0 || wl_display_dispatch_pending(d) < 0)
			return false;
	}
}

/* bytes per pixel and the bit offsets of the channels, 0 if not supported */
static int format_layout(uint32_t format, int shift[3])
{
	bool bgr = false;
	int bpp = 4;
	switch (format) {
	case WL_SHM_FORMAT_ARGB8888:
	case WL_SHM_FORMAT_XRGB8888:
		break;
	case WL_SHM_FORMAT_ABGR8888:
	case WL_SHM_FORMAT_XBGR8888:
		bgr = true;
		break;
	case WL_SHM_FORMAT_RGB888:
		bpp = 3;
		break;
	case WL_SHM_FORMAT_BGR888:
		bpp = 3;
		bgr = true;
		break;
	default:
		return 0;
	}
	shift[0] = bgr ? 0 : 16;
	shift[1] = 8;
	shift[2] = bgr ? 16 : 0;
	return bpp;
}

/* Fill got and in_range of each point. NULL, or why the capture failed. */
const char *pixel_grab(int output, struct pixel_point *pt, int npt, int64_t deadline)
{
	const char *why = NULL;
	struct grab g = { .want_output = output };
	const bool never = false;
	struct wl_shm_pool *pool = NULL;
	struct wl_buffer *buf = NULL;
	struct wl_proxy *frame = NULL;
	uint8_t *map = MAP_FAILED;
	size_t size = 0;
	int fd = -1;

	struct wl_display *d = wl_display_connect(NULL);
	if (!d)
		return "pixel_connect";
	struct wl_registry *reg = wl_display_get_registry(d);
	wl_registry_add_listener(reg, &reg_listener, &g);
	struct wl_callback *cb = wl_display_sync(d);
	wl_callback_add_listener(cb, &sync_listener, &g);
	bool synced = wait_flag(d, &g.synced, &never, deadline);
	wl_callback_destroy(cb);
	if (!synced) {
		why = "pixel_timeout";
		goto out;
	}
	if (!g.output) {
		why = "pixel_no_output";
		goto out;
	}
	if (!g.shm || !g.manager) {
		why = "pixel_no_screencopy";
		goto out;
	}

	/* overlay_cursor=1: what the user sees */
	frame = wl_proxy_marshal_flags(g.manager, MANAGER_CAPTURE_OUTPUT,
		&wlfz_zwlr_screencopy_frame_v1_interface, 1, 0, NULL, 1, g.output);
	wl_proxy_add_listener(frame, (void (**)(void))&frame_listener, &g);
	if (!wait_flag(d, &g.have_buffer, &g.failed, deadline)) {
		why = g.failed ? "pixel_capture_failed" : "pixel_timeout";
		goto out;
	}
	int shift[3], bpp = format_layout(g.format, shift);
	if (!bpp) {
		why = "pixel_format";
		goto out;
	}
	size = (size_t)g.stride * g.h;
	fd = memfd_create("wlfz-pixel", MFD_CLOEXEC);
	if (fd < 0 || ftruncate(fd, (off_t)size) < 0 ||
	    (map = mmap(NULL, size, PROT_READ, MAP_SHARED, fd, 0)) == MAP_FAILED) {
		why = "pixel_memory";
		goto out;
	}
	pool = wl_shm_create_pool(g.shm, fd, (int32_t)size);
	buf = wl_shm_pool_create_buffer(pool, 0, (int32_t)g.w, (int32_t)g.h,
					(int32_t)g.stride, g.format);
	wl_proxy_marshal_flags(frame, FRAME_COPY, NULL, 1, 0, buf);
	if (!wait_flag(d, &g.ready, &g.failed, deadline)) {
		why = g.failed ? "pixel_capture_failed" : "pixel_timeout";
		goto out;
	}

	for (int i = 0; i < npt; i++) {
		int64_t px = pt[i].x < 0 ? (int64_t)g.w + pt[i].x : pt[i].x;
		int64_t py = pt[i].y < 0 ? (int64_t)g.h + pt[i].y : pt[i].y;
		pt[i].in_range = px >= 0 && px < g.w && py >= 0 && py < g.h;
		if (!pt[i].in_range)
			continue;
		if (g.y_invert)
			py = g.h - 1 - py;
		const uint8_t *p = map + (size_t)py * g.stride + (size_t)px * bpp;
		uint32_t v = p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16;
		pt[i].got = ((v >> shift[0]) & 0xff) << 16 | ((v >> shift[1]) & 0xff) << 8 |
			    ((v >> shift[2]) & 0xff);
	}
out:
	if (map != MAP_FAILED)
		munmap(map, size);
	if (fd >= 0)
		close(fd);
	if (frame)
		wl_proxy_destroy(frame);
	if (buf)
		wl_buffer_destroy(buf);
	if (pool)
		wl_shm_pool_destroy(pool);
	if (g.manager)
		wl_proxy_destroy(g.manager);
	if (g.output)
		wl_output_destroy(g.output);
	if (g.shm)
		wl_shm_destroy(g.shm);
	wl_registry_destroy(reg);
	wl_display_disconnect(d);
	return why;
}

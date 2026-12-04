/* sway ctl transport: each `ctl "CMD"` is an IPC RUN_COMMAND sent over
 * $SWAYSOCK on one connection per program. A reply with
 * "success": false is CTL_FAILED.
 *
 * With $WLFZ_STATE_OUT set (fuzz.py run --state-feedback), each
 * checkpoint appends "OP<TAB>GET_TREE reply<LF>" to that file. sway's
 * replies are single-line JSON; a reply equal to the previous one in the
 * same program is written as "=".
 *
 * libc only: wlfz2c.py inlines this file into standalone reproducers. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#include "target.h"

/* fuzzed programs may create outputs; each costs a swapchain in /dev/shm */
#define MAX_CREATE_OUTPUT 4

static int ipc_fd = -1;
static int n_create_output;
static int state_fd = -1;
static uint64_t state_prev;     /* FNV-1a of the last reply written, 0: none */
static bool state_failed;       /* a checkpoint failed: no more this program */

static int64_t mono_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void ipc_close(void)
{
	if (ipc_fd >= 0)
		close(ipc_fd);
	ipc_fd = -1;
}

void target_program_begin(void)
{
	n_create_output = 0;
	state_prev = 0;
	state_failed = false;
}

void target_program_end(void)
{
	ipc_close();
	if (state_fd >= 0)
		close(state_fd);
	state_fd = -1;
}

/* 0 ok, -1 error, -2 deadline */
static int ipc_io(int fd, int wr, uint8_t *buf, size_t len, int64_t end)
{
	size_t off = 0;
	while (off < len) {
		ssize_t r = wr ? send(fd, buf + off, len - off, MSG_NOSIGNAL | MSG_DONTWAIT)
			       : recv(fd, buf + off, len - off, MSG_DONTWAIT);
		if (r > 0) {
			off += (size_t)r;
			continue;
		}
		if (r == 0)
			return -1;
		if (errno == EINTR)
			continue;
		if (errno != EAGAIN)
			return -1;
		int64_t rem = end - mono_ms();
		if (rem <= 0)
			return -2;
		struct pollfd pf = {.fd = fd, .events = wr ? POLLOUT : POLLIN};
		poll(&pf, 1, rem > 100 ? 100 : (int)rem);
	}
	return 0;
}

/* One i3-ipc request of `type` on the per-program connection (opened on
 * first use). 0 with *reply (NUL-terminated, caller frees), -1 error
 * (*why set), -2 deadline. On failure the connection is closed, so a late
 * reply can't be read as the answer to the next request. */
static int ipc_call(uint32_t type, const char *payload, size_t len,
		    int64_t deadline_ms, char **reply, const char **why)
{
	*reply = NULL;
	const char *sock = getenv("SWAYSOCK");
	if (!sock || !*sock || strlen(sock) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
		*why = "ctl_unavailable";
		return -1;
	}
	if (ipc_fd < 0) {
		int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
		struct sockaddr_un sa = {.sun_family = AF_UNIX};
		strcpy(sa.sun_path, sock);
		if (fd < 0 || connect(fd, (struct sockaddr *)&sa, sizeof sa) < 0) {
			if (fd >= 0)
				close(fd);
			*why = "ctl_error";
			return -1;
		}
		ipc_fd = fd;
	}
	/* i3-ipc: magic, u32 length, u32 type, payload */
	uint8_t *msg = calloc(14 + len, 1);
	if (!msg)
		abort();
	memcpy(msg, "i3-ipc", 6);
	uint32_t l = (uint32_t)len;
	memcpy(msg + 6, &l, 4);
	memcpy(msg + 10, &type, 4);
	if (len)
		memcpy(msg + 14, payload, len);
	int r = ipc_io(ipc_fd, 1, msg, 14 + len, deadline_ms);
	free(msg);
	uint8_t hdr[14];
	if (r == 0)
		r = ipc_io(ipc_fd, 0, hdr, 14, deadline_ms);
	char *buf = NULL;
	if (r == 0) {
		uint32_t rl;
		memcpy(&rl, hdr + 6, 4);
		if (memcmp(hdr, "i3-ipc", 6) || rl > (1u << 24)) {
			r = -1;
		} else {
			buf = calloc(rl + 1, 1);
			if (!buf)
				abort();
			r = ipc_io(ipc_fd, 0, (uint8_t *)buf, rl, deadline_ms);
		}
	}
	if (r != 0) {
		free(buf);
		ipc_close();
		*why = "ctl_error";
		return r;
	}
	*reply = buf;
	return 0;
}

enum ctl_result target_ctl(const char *cmd, size_t len, int64_t deadline_ms,
			   const char **why)
{
	if (len >= 13 && !memcmp(cmd, "create_output", 13) &&
	    ++n_create_output > MAX_CREATE_OUTPUT) {
		*why = "ctl_limit";
		return CTL_SKIPPED;
	}
	char *reply;
	int r = ipc_call(0 /* RUN_COMMAND */, cmd, len, deadline_ms, &reply, why);
	if (r == -2)
		return CTL_TIMEOUT;
	if (r != 0)
		return CTL_SKIPPED;
	bool failed = strstr(reply, "\"success\": false") || strstr(reply, "\"success\":false");
	free(reply);
	return failed ? CTL_FAILED : CTL_OK;
}

void target_checkpoint(int op, int64_t deadline_ms)
{
	if (state_failed)
		return;
	if (state_fd < 0) {
		const char *path = getenv("WLFZ_STATE_OUT");
		if (!path || !*path)
			return;
		state_fd = open(path, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0644);
		if (state_fd < 0) {
			state_failed = true;
			return;
		}
	}
	char *reply;
	const char *why;
	if (ipc_call(4 /* GET_TREE */, NULL, 0, deadline_ms, &reply, &why) != 0) {
		state_failed = true;
		return;
	}
	size_t n = strlen(reply);
	uint64_t h = 14695981039346656037ull;
	for (size_t i = 0; i < n; i++)
		h = (h ^ (uint8_t)reply[i]) * 1099511628211ull;
	h |= 1;
	if (memchr(reply, '\n', n)) {
		free(reply);
		return;
	}
	/* the same tree as last time: "=" (the input held may differ) */
	bool same = h == state_prev;
	if (same)
		n = 1;
	{
		char *line = malloc(n + 16);
		if (!line)
			abort();
		int pl = snprintf(line, 16, "%d\t", op);
		memcpy(line + pl, same ? "=" : reply, n);
		line[pl + n] = '\n';
		size_t len = (size_t)pl + n + 1, off = 0;
		while (off < len) {
			ssize_t w = write(state_fd, line + off, len - off);
			if (w < 0 && errno == EINTR)
				continue;
			if (w <= 0)
				break;
			off += (size_t)w;
		}
		free(line);
		/* a short write leaves a line cut off: no more this program */
		if (off < len)
			state_failed = true;
		else
			state_prev = h;
	}
	free(reply);
}

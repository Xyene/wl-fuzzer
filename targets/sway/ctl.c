/* sway ctl transport: each `ctl "CMD"` is an IPC RUN_COMMAND sent over
 * $SWAYSOCK on one connection per program. A reply with
 * "success": false is CTL_FAILED.
 *
 * libc only: wlfz2c.py inlines this file into standalone reproducers. */
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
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

static int64_t mono_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

void target_program_begin(void)
{
	n_create_output = 0;
}

void target_program_end(void)
{
	if (ipc_fd >= 0)
		close(ipc_fd);
	ipc_fd = -1;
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

enum ctl_result target_ctl(const char *cmd, size_t len, int64_t deadline_ms,
			   const char **why)
{
	if (len >= 13 && !memcmp(cmd, "create_output", 13) &&
	    ++n_create_output > MAX_CREATE_OUTPUT) {
		*why = "ctl_limit";
		return CTL_SKIPPED;
	}
	const char *sock = getenv("SWAYSOCK");
	if (!sock || !*sock || strlen(sock) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
		*why = "ctl_unavailable";
		return CTL_SKIPPED;
	}
	if (ipc_fd < 0) {
		int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
		struct sockaddr_un sa = {.sun_family = AF_UNIX};
		strcpy(sa.sun_path, sock);
		if (fd < 0 || connect(fd, (struct sockaddr *)&sa, sizeof sa) < 0) {
			if (fd >= 0)
				close(fd);
			*why = "ctl_error";
			return CTL_SKIPPED;
		}
		ipc_fd = fd;
	}
	/* i3-ipc: magic, u32 length, u32 type (0 = RUN_COMMAND), payload */
	uint8_t *msg = calloc(14 + len, 1);
	if (!msg)
		abort();
	memcpy(msg, "i3-ipc", 6);
	uint32_t l = (uint32_t)len, type = 0;
	memcpy(msg + 6, &l, 4);
	memcpy(msg + 10, &type, 4);
	memcpy(msg + 14, cmd, len);
	int r = ipc_io(ipc_fd, 1, msg, 14 + len, deadline_ms);
	free(msg);
	uint8_t hdr[14];
	if (r == 0)
		r = ipc_io(ipc_fd, 0, hdr, 14, deadline_ms);
	char *reply = NULL;
	if (r == 0) {
		uint32_t rl;
		memcpy(&rl, hdr + 6, 4);
		if (memcmp(hdr, "i3-ipc", 6) || rl > (1u << 24)) {
			r = -1;
		} else {
			reply = calloc(rl + 1, 1);
			if (!reply)
				abort();
			r = ipc_io(ipc_fd, 0, (uint8_t *)reply, rl, deadline_ms);
		}
	}
	if (r != 0) {
		free(reply);
		target_program_end();
		if (r == -2)
			return CTL_TIMEOUT;
		*why = "ctl_error";
		return CTL_SKIPPED;
	}
	bool failed = strstr(reply, "\"success\": false") || strstr(reply, "\"success\":false");
	free(reply);
	return failed ? CTL_FAILED : CTL_OK;
}

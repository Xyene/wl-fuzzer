/*
 * wl-fuzzer coverage shim (coverage/build/libcov_shim.so).
 *
 * Implements __sanitizer_cov_trace_pc for a compositor built with
 * -fsanitize-coverage=trace-pc and linked against this library: an
 * AFL-style 256 KiB hitcount edge map in POSIX shm named by $FUZZ_COV_SHM,
 * with the cur/prev_loc edge scheme. The PC is hashed MODULE-RELATIVE
 * (pc - load base, salted by the module's basename) so edge ids are stable
 * across restarts despite ASLR (PIE executables, shared libraries).
 *
 * Built WITHOUT -fsanitize-coverage (it would recurse) and without ASan.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <link.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAP_SIZE 1048576u
#define MAX_MODS 256

struct mod {
	uintptr_t start, end; /* executable PT_LOAD range [start, end) */
	uintptr_t base;       /* dlpi_addr */
	uint32_t salt;        /* hash of basename */
};

static volatile uint8_t *cov_map = NULL;
/* initial-exec: avoid __tls_get_addr on every edge from a DSO */
static __thread uint32_t prev_loc __attribute__((tls_model("initial-exec"))) = 0;
static __thread int last_mod __attribute__((tls_model("initial-exec"))) = -1;

static struct mod mods[MAX_MODS];
static int n_mods = 0;
static int rescans = 0;

static uint32_t fnv1a(const char *s) {
	uint32_t h = 2166136261u;
	for (; *s; s++) {
		h = (h ^ (uint8_t)*s) * 16777619u;
	}
	return h;
}

static int phdr_cb(struct dl_phdr_info *info, size_t size, void *data) {
	(void)size;
	(void)data;
	const char *name = info->dlpi_name ? info->dlpi_name : "";
	const char *slash = strrchr(name, '/');
	const char *base = slash ? slash + 1 : name;
	uint32_t salt = fnv1a(base); /* "" = main executable */
	for (int i = 0; i < info->dlpi_phnum && n_mods < MAX_MODS; i++) {
		const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
		if (ph->p_type != PT_LOAD || !(ph->p_flags & PF_X)) {
			continue;
		}
		struct mod *m = &mods[n_mods++];
		m->start = info->dlpi_addr + ph->p_vaddr;
		m->end = m->start + ph->p_memsz;
		m->base = info->dlpi_addr;
		m->salt = salt;
	}
	return 0;
}

static int mod_cmp(const void *a, const void *b) {
	const struct mod *x = a, *y = b;
	return x->start < y->start ? -1 : x->start > y->start;
}

static void scan_modules(void) {
	n_mods = 0;
	dl_iterate_phdr(phdr_cb, NULL);
	qsort(mods, n_mods, sizeof(mods[0]), mod_cmp);
}

static int find_mod(uintptr_t pc) {
	int lo = 0, hi = n_mods - 1;
	while (lo <= hi) {
		int mid = (lo + hi) / 2;
		if (pc < mods[mid].start) {
			hi = mid - 1;
		} else if (pc >= mods[mid].end) {
			lo = mid + 1;
		} else {
			return mid;
		}
	}
	return -1;
}

__attribute__((constructor))
static void cov_shim_init(void) {
	const char *shm_name = getenv("FUZZ_COV_SHM");
	if (!shm_name || !shm_name[0]) {
		return;
	}
	int fd = shm_open(shm_name, O_RDWR, 0600);
	if (fd < 0) {
		return;
	}
	void *p = mmap(NULL, MAP_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	close(fd);
	if (p == MAP_FAILED) {
		return;
	}
	/* All DT_NEEDED objects are mapped before any constructor runs. */
	scan_modules();
	cov_map = (volatile uint8_t *)p;
}

void __sanitizer_cov_trace_pc(void) {
	volatile uint8_t *m = cov_map;
	if (!m) {
		return;
	}
	uintptr_t pc = (uintptr_t)__builtin_return_address(0);
	int i = last_mod;
	if (i < 0 || i >= n_mods || pc < mods[i].start || pc >= mods[i].end) {
		i = find_mod(pc);
		if (i < 0 && rescans < 8) { /* dlopen()ed after init: rare */
			rescans++;
			scan_modules();
			i = find_mod(pc);
		}
		last_mod = i;
	}
	uintptr_t rel = i >= 0 ? (pc - mods[i].base) ^ mods[i].salt : pc;
	uint32_t cur = (uint32_t)(((rel ^ (rel >> 12)) * 2654435761u) & (MAP_SIZE - 1u));
	uint32_t edge = (cur ^ prev_loc) & (MAP_SIZE - 1u);
	prev_loc = cur >> 1;
	uint8_t v = m[edge];
	if (v != 255) {
		m[edge] = (uint8_t)(v + 1u);
	}
}

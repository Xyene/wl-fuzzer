/* Side metadata emitted by gen_protocols.py next to the scanner tables. */
#ifndef WLFZ_META_H
#define WLFZ_META_H
#include <stddef.h>
#include <stdint.h>
#include <wayland-util.h>

struct wlfz_enum_entry {
	uint32_t value;
	int since;
};

struct wlfz_enum_meta {
	const char *name;       /* "interface.enum" */
	const char *protocol;   /* protocol owning the enum */
	int bitfield;           /* 1 if bitfield="true" */
	int nentries;
	const struct wlfz_enum_entry *entries;
};

struct wlfz_arg_meta {
	const char *name;
	char type;              /* i u f s o n a h */
	const char *iface;      /* object/new_id interface or NULL */
	int allow_null;
	const struct wlfz_enum_meta *en;
};

struct wlfz_msg_meta {
	const char *name;
	int since;
	int destructor;
	int nargs;              /* XML-level args (untyped new_id counts once) */
	const struct wlfz_arg_meta *args;
};

struct wlfz_iface_meta {
	const char *name;
	const char *protocol;
	int version;
	const struct wl_interface *iface;
	int nreq;
	const struct wlfz_msg_meta *reqs;
	int nev;
	const struct wlfz_msg_meta *evs;
};

extern const struct wlfz_iface_meta wlfz_ifaces[]; /* sorted by name */
extern const int wlfz_n_ifaces;

#endif

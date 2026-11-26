# wlfz-client build.
#
#   make TARGET=sway        link the sway target (targets/sway/)
#   make                    TARGET=none: ctl ops are skipped
#
# A target supplies targets/$(TARGET)/target.mk with TARGET_SRCS (its ctl
# implementation, see src/target.h) and optionally TARGET_XML (extra
# protocol XML files or directories) and TARGET_GLOBALS (the globals the
# compositor advertises, written to build/protocols.json for the engine).
# XML=... adds protocol sources ahead of the target's. After those come
# ../protocols (vendored wlroots protocols, which many compositors
# implement) and the system's wayland and wayland-protocols.
TARGET ?= none
include ../targets/$(TARGET)/target.mk

CC ?= gcc
CFLAGS ?= -O2 -g -Wall -Wextra -Wno-unused-parameter
ASAN_CFLAGS = -O1 -g -Wall -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined
# DT_RPATH (not RUNPATH) wins over LD_LIBRARY_PATH: a harness may pass the
# compositor's LD_LIBRARY_PATH (sanitized libwayland/xkbcommon) to the
# client, but the client must always use the system libraries.
LIBDIR ?= $(shell pkg-config --variable=libdir wayland-client)
LIBS = -Wl,--disable-new-dtags,-rpath,$(LIBDIR) -lwayland-client -lxkbcommon -lm
GEN = build/gen
SRCS = src/main.c src/parse.c src/run.c src/json.c $(TARGET_SRCS)
HDRS = src/wlfz.h src/wlfz_meta.h src/target.h
GEN_ARGS = $(foreach x,$(XML) $(TARGET_XML) ../protocols,--xml $(x)) \
	$(if $(TARGET_GLOBALS),--globals $(TARGET_GLOBALS),)

all: build/wlfz-client

# regenerate when the target (and with it the protocol set) changes
build/target-$(TARGET):
	mkdir -p build
	rm -f build/target-*
	touch $@

$(GEN)/stamp: gen_protocols.py build/target-$(TARGET)
	python3 gen_protocols.py $(GEN_ARGS)
	touch $@

build/gen.a: $(GEN)/stamp
	rm -f $@ build/gen-obj/*.o
	mkdir -p build/gen-obj
	for f in $(GEN)/*-protocol.c $(GEN)/wlfz_registry.c; do \
		$(CC) -O1 -g -fPIC -Isrc -c $$f -o build/gen-obj/$$(basename $$f .c).o || exit 1; \
	done
	ar rcs $@ build/gen-obj/*.o

build/wlfz-client: $(SRCS) $(HDRS) build/gen.a build/target-$(TARGET)
	$(CC) $(CFLAGS) -Isrc -o $@ $(SRCS) build/gen.a $(LIBS)

asan: build/wlfz-client-asan

build/wlfz-client-asan: $(SRCS) $(HDRS) build/gen.a build/target-$(TARGET)
	$(CC) $(ASAN_CFLAGS) -Isrc -o $@ $(SRCS) build/gen.a $(LIBS)

test: build/wlfz-client
	bash test.sh

clean:
	rm -rf build/wlfz-client build/wlfz-client-asan build/gen.a build/gen-obj

distclean:
	rm -rf build

.PHONY: all asan test clean distclean

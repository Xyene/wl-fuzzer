# Coverage shim for instrumented compositors (see cov_shim.c). Link the
# compositor with -Lcoverage/build -lcov_shim; the harness puts
# coverage/build on LD_LIBRARY_PATH.
CC ?= gcc

all: build/libcov_shim.so

# rename, never overwrite in place: running compositors map the old inode
build/libcov_shim.so: cov_shim.c
	mkdir -p build
	$(CC) -O2 -g -fPIC -shared -Wall -o $@.new $<
	mv -f $@.new $@

clean:
	rm -rf build

.PHONY: all clean

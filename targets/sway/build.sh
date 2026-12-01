#!/bin/bash
# Build sway (with its wlroots, libwayland, libxkbcommon, libdrm and pixman
# subprojects) for fuzzing:
#
#   targets/sway/build.sh asan|planted|plain SWAY_SRC
#
# SWAY_SRC is a sway checkout with its subprojects set up (meson
# subprojects download). Each variant installs to
# $WLFZ_SWAY_BUILDS/inst-VARIANT (default targets/sway/build/), which is
# where targets/sway/instance.py looks for --build VARIANT.
#
#   asan     ASan + UBSan, frame pointers, -fsanitize-coverage=trace-pc on
#            sway and every subproject except pixman's c_args override (see
#            below); every DSO links coverage/build/libcov_shim.so
#   planted  asan, plus planted.patch: two known crashes, for checking that
#            the pipeline finds and classifies crashes
#   plain    no sanitizers, no coverage: a normal build for triage
set -euo pipefail
V=${1:?usage: build.sh asan|planted|plain SWAY_SRC}
SRC=$(cd "${2:?usage: build.sh asan|planted|plain SWAY_SRC}" && pwd)
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
OUT=${WLFZ_SWAY_BUILDS:-$HERE/build}
case $V in asan|planted|plain) ;; *) echo "usage: $0 asan|planted|plain SWAY_SRC"; exit 2 ;; esac
mkdir -p "$OUT"
B=$OUT/build-$V
I=$OUT/inst-$V
export ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=print_stacktrace=1

if [ $V = planted ]; then
  # a patched copy of the source tree
  P=$OUT/src-planted
  if [ ! -f "$P/.planted" ]; then
    rm -rf "$P"
    cp -a "$SRC" "$P"
    patch -d "$P" -p1 < "$HERE/planted.patch"
    touch "$P/.planted"
  fi
  SRC=$P
fi

COMMON=(--prefix=/opt/sway --buildtype=debugoptimized
  -Dman-pages=disabled -Dwerror=false -Dlibdrm:werror=false -Dpixman:werror=false
  -Dwlroots:werror=false -Dwayland:werror=false
  -Dwayland:tests=false -Dwayland:documentation=false)

if [ $V = plain ]; then
  [ -f "$B/build.ninja" ] || meson setup "$B" "$SRC" "${COMMON[@]}"
else
  make -s -C "$REPO/coverage"
  COV=$REPO/coverage/build
  SAN="-fno-omit-frame-pointer"
  LINK="-L$COV -Wl,-rpath,$COV -Wl,--no-as-needed -lcov_shim -Wl,--as-needed"
  # -Dpixman:c_args does not take effect: pixman is instrumented too; the
  # harness can swap in the plain build's libpixman (uninstrumented_pixman)
  [ -f "$B/build.ninja" ] || meson setup "$B" "$SRC" "${COMMON[@]}" \
    -Db_sanitize=address,undefined -Db_lundef=false \
    "-Dc_args=$SAN -fsanitize-coverage=trace-pc" "-Dc_link_args=$LINK" \
    "-Dpixman:c_args=$SAN"
fi
nice ninja -C "$B"
rm -rf "$I.new"
DESTDIR=$I.new meson install -C "$B" --no-rebuild >/dev/null
# swap in place of the old tree only once the new one is complete
rm -rf "$I.old"; [ -d "$I" ] && mv "$I" "$I.old"; mv "$I.new" "$I"; rm -rf "$I.old"
echo "BUILD-OK $V -> $I/opt/sway"

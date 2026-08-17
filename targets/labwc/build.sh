#!/bin/bash
# Build labwc (with its wlroots, libwayland, libxkbcommon, libdrm and pixman
# subprojects) for fuzzing:
#
#   targets/labwc/build.sh VARIANT LABWC_SRC [WLROOTS_SRC]
#
# VARIANT is asan or plain, optionally with a suffix naming the wlroots tree
# (asan-merge, plain-merge, ...):
#
#   asan[-NAME]   ASan + UBSan, frame pointers, -fsanitize-coverage=trace-pc
#                 on labwc and every subproject; every DSO links
#                 coverage/build/libcov_shim.so
#   plain[-NAME]  no sanitizers, no coverage: a normal build for triage
#
# LABWC_SRC is a labwc source tree whose subprojects/ holds wayland,
# wayland-protocols, libdrm, libxkbcommon, pixman (and wlroots, unless
# WLROOTS_SRC is given) with their .wrap files. WLROOTS_SRC replaces the
# wlroots subproject. The source is copied to
# $WLFZ_LABWC_BUILDS/src-VARIANT/labwc-src (crash classification keys on
# "labwc-src/") and built in src-VARIANT/build; a labwc release that asks
# for wlroots 0.20 gets wlroots-0.21.patch there when WLROOTS_SRC is 0.21. Each variant installs to
# $WLFZ_LABWC_BUILDS/inst-VARIANT (default targets/labwc/build/), where
# targets/labwc/instance.py looks for --build VARIANT, and records what it
# was built from in opt/labwc/share/wlfz/build.json.
set -euo pipefail
USAGE="usage: build.sh asan|plain[-NAME] LABWC_SRC [WLROOTS_SRC]"
V=${1:?$USAGE}
SRC=$(cd "${2:?$USAGE}" && pwd)
WLR=${3:+$(cd "$3" && pwd)}
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
OUT=${WLFZ_LABWC_BUILDS:-$HERE/build}
BASE=${V%%-*}
case $BASE in asan|plain) ;; *) echo "$USAGE"; exit 2 ;; esac
case $V in */*|*..*) echo "$USAGE"; exit 2 ;; esac
mkdir -p "$OUT"
# the build dir sits next to the source copy, so that source paths in
# debug info and assert messages are ../labwc-src/... for every variant
B=$OUT/src-$V/build
I=$OUT/inst-$V
export ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=print_stacktrace=1

[ -n "$WLR" ] || WLR=$(readlink -f "$SRC/subprojects/wlroots")
[ -f "$WLR/meson.build" ] || { echo "no wlroots source at $WLR"; exit 2; }

# labwc releases ask for wlroots 0.20; wlroots-0.21.patch ports them
WLR_VERSION=$(sed -n "s/^\tversion: '\([0-9.]*\).*/\1/p" "$WLR/meson.build" | head -1)
PATCHES=()
if grep -q "'wlroots-0.20'" "$SRC/meson.build" && [ "${WLR_VERSION%.*}" = 0.21 ]; then
  PATCHES+=("$HERE/wlroots-0.21.patch")
fi

rev() {
  git -C "$1" rev-parse HEAD 2>/dev/null || cat "$1/.rev" 2>/dev/null || echo unknown
}

stamp() {
  local p
  for p in "${PATCHES[@]}"; do
    echo "$(basename "$p") $(sha256sum < "$p" | cut -d' ' -f1)"
  done
  echo "labwc $SRC $(rev "$SRC")"
  echo "wlroots $WLR $(rev "$WLR")"
}

# a copy named labwc-src, redone when the patches or either tree change
P=$OUT/src-$V/labwc-src
if [ "$(cat "$P/.wlfz-stamp" 2>/dev/null)" != "$(stamp)" ]; then
  rm -rf "$OUT/src-$V"
  mkdir -p "$OUT/src-$V"
  cp -a "$SRC" "$P"
  # relative subproject symlinks would dangle in the copy
  for l in "$SRC"/subprojects/*; do
    if [ -L "$l" ]; then
      ln -sfn "$(readlink -f "$l")" "$P/subprojects/$(basename "$l")"
    fi
  done
  rm -rf "$P/subprojects/wlroots"
  ln -sfn "$WLR" "$P/subprojects/wlroots"
  for p in "${PATCHES[@]}"; do
    patch -s -d "$P" -p1 < "$p"
  done
  stamp > "$P/.wlfz-stamp"
fi

COMMON=(--prefix=/opt/labwc --buildtype=debugoptimized
  -Dxwayland=disabled -Dsvg=disabled -Dicon=disabled -Dman-pages=disabled
  -Dlabnag=disabled -Dnls=disabled -Dsystemd-session=disabled
  -Dwlroots:xwayland=disabled -Dwlroots:werror=false
  -Dlibdrm:werror=false -Dpixman:werror=false -Dwayland:werror=false
  -Dwayland:tests=false -Dwayland:documentation=false)

if [ $BASE = plain ]; then
  [ -f "$B/build.ninja" ] || meson setup "$B" "$P" "${COMMON[@]}"
else
  make -s -C "$REPO/coverage"
  COV=$REPO/coverage/build
  SAN="-fno-omit-frame-pointer"
  LINK="-L$COV -Wl,-rpath,$COV -Wl,--no-as-needed -lcov_shim -Wl,--as-needed"
  [ -f "$B/build.ninja" ] || meson setup "$B" "$P" "${COMMON[@]}" \
    -Db_sanitize=address,undefined -Db_lundef=false \
    "-Dc_args=$SAN -fsanitize-coverage=trace-pc" "-Dc_link_args=$LINK"
fi
nice ninja -C "$B"
rm -rf "$I.new"
DESTDIR=$I.new meson install -C "$B" --no-rebuild >/dev/null

# build metadata, read by targets/labwc/instance.py
mkdir -p "$I.new/opt/labwc/share/wlfz"
python3 - "$I.new/opt/labwc/share/wlfz/build.json" "$V" "$SRC" "$(rev "$SRC")" \
  "$WLR" "$(rev "$WLR")" "$(stamp | grep -v '^labwc \|^wlroots ' || true)" <<'EOF'
import json, sys, time
out, variant, src, rev, wlr, wlr_rev, stamp = sys.argv[1:]
patches = [dict(zip(("name", "sha256"), l.split())) for l in stamp.splitlines() if l]
json.dump({"variant": variant, "labwc_src": src, "labwc_rev": rev,
           "wlroots_src": wlr, "wlroots_rev": wlr_rev, "patches": patches,
           "built": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())},
          open(out, "w"), indent=1, sort_keys=True)
EOF

# swap in place of the old tree only once the new one is complete
rm -rf "$I.old"; [ -d "$I" ] && mv "$I" "$I.old"; mv "$I.new" "$I"; rm -rf "$I.old"
echo "BUILD-OK $V -> $I/opt/labwc"

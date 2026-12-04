#!/bin/bash
# Build sway (with its wlroots, libwayland, libxkbcommon, libdrm and pixman
# subprojects) for fuzzing:
#
#   targets/sway/build.sh VARIANT SWAY_SRC
#
# SWAY_SRC is a sway checkout with its subprojects set up (meson
# subprojects download). Each variant installs to
# $WLFZ_SWAY_BUILDS/inst-VARIANT (default targets/sway/build/), which is
# where targets/sway/instance.py looks for --build VARIANT.
#
#   asan     ASan + UBSan, frame pointers, -fsanitize-coverage=trace-pc on
#            sway and every subproject but pixman (cc-nocov-pixman); every
#            DSO links coverage/build/libcov_shim.so
#   planted  asan, plus planted.patch: two known crashes, for checking that
#            the pipeline finds and classifies crashes
#   plain    no sanitizers, no coverage: a normal build for triage
#
#   asan-input, plain-input, planted-input
#            the same, plus synth-input.patch: the fuzz-only `synth` IPC
#            command that creates and drives synthetic input devices
#            (keyboard, pointer, touch, tablet tool + pad, switches). Programs
#            that use `synth` replay only on an -input build.
#
#   any of the above + -ndebug (asan-ndebug, asan-input-ndebug, ...)
#            built with -Db_ndebug=true for sway and its subprojects, as
#            distributions ship them: assert() is compiled out, and
#            sway_assert logs its message but no longer aborts
#
#   any of the above + -xwl (asan-xwl, asan-input-xwl, planted-xwl, ...)
#            Xwayland forced on in wlroots, and with it in sway (meson fails
#            if libxcb or Xwayland is missing instead of leaving it out); instances of
#            these builds run Xwayland (targets/sway/xwl.py). planted*-xwl
#            also gets planted-xwl.patch (planted bug X1, an X11 title).
#
# Every install records what it was built from in
# opt/sway/share/wlfz/build.json (variant, source, patches + sha256).
set -euo pipefail
USAGE="usage: build.sh asan|planted|plain[-input][-ndebug][-xwl] SWAY_SRC"
V=${1:?$USAGE}
SRC=$(cd "${2:?$USAGE}" && pwd)
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
OUT=${WLFZ_SWAY_BUILDS:-$HERE/build}
V0=${V%-xwl}
XWL=0; [ "$V0" != "$V" ] && XWL=1
V1=${V0%-ndebug}
NDEBUG=0; [ "$V1" != "$V0" ] && NDEBUG=1
case $V1 in asan|planted|plain|asan-input|planted-input|plain-input) ;; *) echo "$USAGE"; exit 2 ;; esac
INPUT=0; [ "${V1%-input}" != "$V1" ] && INPUT=1
BASE=${V1%-input}
mkdir -p "$OUT"
B=$OUT/build-$V
I=$OUT/inst-$V
export ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=print_stacktrace=1
# UBSan's float checks for the sanitized variants, a -fsanitize= list
# (empty: none). float-divide-by-zero is left out: sway and wlroots divide
# floats by zero on purpose (an unused gap for a lone child, scales of an
# empty box), and it reports several such sites in a few hundred programs
FLOAT_SAN=${WLFZ_SWAY_FLOAT_SAN-float-cast-overflow}
ORIG_SRC=$SRC

PATCHES=()
[ $BASE = planted ] && PATCHES+=("$HERE/planted.patch")
[ $BASE = planted ] && [ $XWL = 1 ] && PATCHES+=("$HERE/planted-xwl.patch")
[ $INPUT = 1 ] && PATCHES+=("$HERE/synth-input.patch")

patch_stamp() {
  local p
  for p in "${PATCHES[@]}"; do
    echo "$(basename "$p") $(sha256sum < "$p" | cut -d' ' -f1)"
  done
}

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
elif [ ${#PATCHES[@]} -gt 0 ]; then
  # a patched copy named sway-src (crash classification keys on
  # "../sway-src/"), redone whenever a patch changes
  P=$OUT/src-$V/sway-src
  if [ "$(cat "$P/.wlfz-patches" 2>/dev/null)" != "$(patch_stamp)" ]; then
    rm -rf "$OUT/src-$V"
    mkdir -p "$OUT/src-$V"
    cp -a "$SRC" "$P"
    # relative subproject symlinks would dangle in the copy
    for l in "$SRC"/subprojects/*; do
      if [ -L "$l" ] && [ "$(readlink "$l" | cut -c1)" != / ]; then
        ln -sfn "$(readlink -f "$l")" "$P/subprojects/$(basename "$l")"
      fi
    done
    for p in "${PATCHES[@]}"; do
      patch -s -d "$P" -p1 < "$p"
    done
    patch_stamp > "$P/.wlfz-patches"
  fi
  SRC=$P
fi

COMMON=(--prefix=/opt/sway --buildtype=debugoptimized
  -Dman-pages=disabled -Dwerror=false -Dlibdrm:werror=false -Dpixman:werror=false
  -Dwlroots:werror=false -Dwayland:werror=false
  -Dwayland:tests=false -Dwayland:documentation=false)
# sway has no option of its own: it builds Xwayland support when wlroots has it
[ $XWL = 1 ] && COMMON+=(-Dwlroots:xwayland=enabled)
# b_ndebug is a global option: it applies to the subprojects too. wlroots'
# tests don't build with NDEBUG (test/test_box.c).
[ $NDEBUG = 1 ] && COMMON+=(-Db_ndebug=true -Dwlroots:tests=false)

if [ $BASE = plain ]; then
  [ -f "$B/build.ninja" ] || meson setup "$B" "$SRC" "${COMMON[@]}"
else
  make -s -C "$REPO/coverage"
  COV=$REPO/coverage/build
  SAN="-fno-omit-frame-pointer"
  # GCC's -fsanitize=undefined leaves out float-cast-overflow: a NaN or
  # out-of-range double converted to int is UB that it doesn't report
  if [ -n "$FLOAT_SAN" ]; then SAN="$SAN -fsanitize=$FLOAT_SAN"; fi
  LINK="-L$COV -Wl,-rpath,$COV -Wl,--no-as-needed -lcov_shim -Wl,--as-needed"
  # a build dir set up with other float checks (none, before they were
  # added), or before pixman was left uninstrumented, is set up again
  if [ -f "$B/build.ninja" ] && [ "$(cat "$B/.wlfz-float-san" 2>/dev/null)" != "$FLOAT_SAN" ]; then
    rm -rf "$B"
  fi
  [ -f "$B/.wlfz-nocov-pixman" ] || rm -rf "$B"
  # pixman without trace-pc (-Dpixman:c_args doesn't override c_args): see
  # cc-nocov-pixman
  if [ ! -f "$B/build.ninja" ]; then
    CC="$HERE/cc-nocov-pixman ${CC:-cc}" meson setup "$B" "$SRC" "${COMMON[@]}" \
      -Db_sanitize=address,undefined -Db_lundef=false \
      "-Dc_args=$SAN -fsanitize-coverage=trace-pc" "-Dc_link_args=$LINK"
    echo "$FLOAT_SAN" > "$B/.wlfz-float-san"
    touch "$B/.wlfz-nocov-pixman"
  fi
fi
nice ninja -C "$B"
rm -rf "$I.new"
DESTDIR=$I.new meson install -C "$B" --no-rebuild >/dev/null

# build metadata, read by targets/sway/instance.py
REV=$(git -C "$ORIG_SRC" rev-parse HEAD 2>/dev/null || cat "$ORIG_SRC/.rev" 2>/dev/null || echo unknown)
mkdir -p "$I.new/opt/sway/share/wlfz"
if [ $BASE = plain ]; then FLOAT_SAN=; fi
python3 - "$I.new/opt/sway/share/wlfz/build.json" "$V" "$ORIG_SRC" "$REV" "$(patch_stamp)" "$XWL" \
    "$NDEBUG" "$FLOAT_SAN" <<'EOF'
import json, sys, time
out, variant, src, rev, stamp, xwl, ndebug, float_san = sys.argv[1:]
patches = [dict(zip(("name", "sha256"), l.split())) for l in stamp.splitlines() if l]
json.dump({"variant": variant, "sway_src": src, "sway_rev": rev, "patches": patches,
           "synth_input": any(p["name"] == "synth-input.patch" for p in patches),
           "xwayland": xwl == "1", "ndebug": ndebug == "1",
           "float_sanitize": [f for f in float_san.split(",") if f],
           "built": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())},
          open(out, "w"), indent=1, sort_keys=True)
EOF

# swap in place of the old tree only once the new one is complete
rm -rf "$I.old"; [ -d "$I" ] && mv "$I" "$I.old"; mv "$I.new" "$I"; rm -rf "$I.old"
echo "BUILD-OK $V -> $I/opt/sway"

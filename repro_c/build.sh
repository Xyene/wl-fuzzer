#!/bin/bash
# build.sh <casedir> [--no-gen]
#
# Make a recorded crash case self-contained and compile its reproducer:
#   1. (re)transpile the case to <casedir>/repro.c   (unless --no-gen)
#   2. copy every protocol XML the case uses into <casedir>/
#   3. run wayland-scanner (client-header + private-code) for each
#   4. write a standalone <casedir>/build.sh (uses only local files)
#   5. cc -O0 -g repro.c *-protocol.c $(pkg-config ... wayland-client) -o repro
#
# After this, the case directory is portable: `cd <casedir> && ./build.sh`
# rebuilds with no dependency on the fuzzer tree.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CASE="${1:?usage: build.sh <casedir> [--no-gen]}"
CASE="$(cd "$CASE" && pwd)"
GEN=1
[ "${2:-}" = "--no-gen" ] && GEN=0

if [ "$GEN" = 1 ] || [ ! -f "$CASE/repro.c" ]; then
	python3 "$HERE/wlfz2c.py" "$CASE" --out "$CASE"
fi
MAN="$CASE/repro_c.manifest.json"
[ -f "$MAN" ] || { echo "build.sh: missing $MAN (run wlfz2c.py first)" >&2; exit 2; }

# copy the protocol XMLs this case references into the case dir
python3 - "$MAN" "$CASE" <<'PY'
import json, os, shutil, sys
man = json.load(open(sys.argv[1])); case = sys.argv[2]
for base, path in man.get("xmls", {}).items():
    dst = os.path.join(case, base + ".xml")
    if os.path.abspath(path) != os.path.abspath(dst):
        shutil.copyfile(path, dst)
print("protocols:", " ".join(sorted(man.get("xmls", {}))) or "(core only)")
PY

# drop a standalone build script into the case dir
cat > "$CASE/build.sh" <<'CASESH'
#!/bin/bash
# Standalone build for this recorded wl-fuzzer crash reproducer.
# Self-contained: uses only repro.c and the *.xml copied into this directory.
set -euo pipefail
cd "$(dirname "$0")"
command -v wayland-scanner >/dev/null || { echo "need wayland-scanner" >&2; exit 1; }
for xml in *.xml; do
	[ -e "$xml" ] || continue
	b="${xml%.xml}"
	wayland-scanner client-header "$xml" "$b-client-protocol.h"
	wayland-scanner private-code   "$xml" "$b-protocol.c"
done
EXTRA=""
grep -q RT_USE_KEYMAP repro.c && EXTRA="-lxkbcommon"
grep -q "^#define WLFZ_X11" repro.c && EXTRA="$EXTRA $(pkg-config --cflags --libs xcb xcb-shape xcb-xfixes)"
shopt -s nullglob
cc -O0 -g -Wall -Wno-unused-function -o repro repro.c *-protocol.c \
	$(pkg-config --cflags --libs wayland-client) $EXTRA
echo "built ./repro"
CASESH
chmod +x "$CASE/build.sh"

# run it
( cd "$CASE" && ./build.sh )
echo "OK: $CASE/repro"

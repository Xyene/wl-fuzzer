#!/bin/bash
# Run client/examples/*.wlfz (and the linked target's examples) against a
# private compositor and check the result JSON:
#   harness/launch.py --target T [--build B | --compositor CMD] -- bash client/test.sh [--asan]
# Needs WAYLAND_DISPLAY etc. and WLFZ_COMPOSITOR_PID, which launch.py exports.
set -u
cd "$(dirname "$0")"
[ -n "${WLFZ_COMPOSITOR_PID:-}" ] || { echo "run under harness/launch.py"; exit 2; }
BIN=build/wlfz-client
[ "${1:-}" = "--asan" ] && BIN=build/wlfz-client-asan
T=$(ls build/target-* 2>/dev/null | head -1); T=${T#build/target-}
[ -n "$T" ] || { echo "build the client first (make TARGET=...)"; exit 1; }
make -s TARGET=$T all asan >/dev/null || { echo "build failed"; exit 1; }
EX=(examples/*.wlfz)
[ -d ../targets/$T/examples ] && EX+=(../targets/$T/examples/*.wlfz)
TCHK=../targets/$T/examples/checks.py
export ASAN_OPTIONS=${ASAN_OPTIONS:-detect_leaks=1:abort_on_error=1}
OUT=$(mktemp -d /tmp/wlfz-client-test-XXXXXX)
FAIL=0
step() { if [ "$1" = 0 ]; then echo "PASS $2"; else echo "FAIL $2"; FAIL=1; fi; }
echo "target $T, ${#EX[@]} examples"

# 1. every example, one process per example
: > $OUT/all.jsonl
for f in "${EX[@]}"; do
	$BIN --result $OUT/one.jsonl $f 2>$OUT/stderr.txt; rc=$?
	cat $OUT/one.jsonl >> $OUT/all.jsonl
	[ $rc = 0 ] || { echo "FAIL $f exit $rc"; cat $OUT/stderr.txt | tail -20; FAIL=1; }
	grep -q "ERROR: AddressSanitizer\|runtime error:\|LeakSanitizer" $OUT/stderr.txt && { echo "FAIL $f sanitizer"; FAIL=1; }
done
python3 tools/check_results.py $OUT/all.jsonl $TCHK || FAIL=1
grep -q "\"target\": \"$T\"" $OUT/all.jsonl
step $? "results report target $T"

# 2. all examples back-to-back in one process (fresh connections each)
N=${#EX[@]}
$BIN --result $OUT/multi.jsonl "${EX[@]}" 2>/dev/null; rc=$?
L=$(wc -l < $OUT/multi.jsonl)
step $([ $rc = 0 ] && [ $L = $N ] && python3 tools/check_results.py $OUT/multi.jsonl $TCHK >/dev/null && echo 0 || echo 1) "multi-program run ($L/$N results, exit $rc)"

# 3. parse error -> exit 2, result line with parse_error, later programs still run
printf 'connect c0\nfrobnicate c0\n' > $OUT/bad.wlfz
$BIN --result $OUT/bad.jsonl $OUT/bad.wlfz examples/xdg_toplevel_shm.wlfz 2>/dev/null; rc=$?
step $([ $rc = 2 ] && [ $(wc -l < $OUT/bad.jsonl) = 2 ] && grep -q '"parse_error": "line 2' $OUT/bad.jsonl && echo 0 || echo 1) "parse error -> exit 2 (got $rc)"

# 3b. "ipc" (old name of ctl) parses: no parse error, the connect fails
printf 'connect c0\nipc "nop wlfz"\n' > $OUT/ipc.wlfz
WAYLAND_DISPLAY=wayland-nonexistent $BIN --result $OUT/ipc.jsonl $OUT/ipc.wlfz 2>/dev/null; rc=$?
step $([ $rc = 3 ] && grep -q '"connect_failed": true' $OUT/ipc.jsonl && ! grep -q '"parse_error": "' $OUT/ipc.jsonl && echo 0 || echo 1) "ipc alias parses (got $rc)"

# 3c. patterned shm fds (solid, quad, checker) create valid buffers and reject bad specs
cat > $OUT/pat.wlfz <<'EOF'
connect c0
bind c0 comp wl_compositor 4
bind c0 shm wl_shm 1
bind c0 wm xdg_wm_base 2
req shm.create_pool new:p1 h:shm:solid:16x16:ff0000 i:1024
req p1.create_buffer new:b1 i:0 i:16 i:16 i:64 u:0
req shm.create_pool new:p2 h:shm:quad:24x12 i:1152
req p2.create_buffer new:b2 i:0 i:24 i:12 i:96 u:0
req shm.create_pool new:p3 h:shm:quad:8x8:ff112233:ff445566:ff778899:ffaabbcc i:256
req p3.create_buffer new:b3 i:0 i:8 i:8 i:32 u:0
req shm.create_pool new:p4 h:shm:checker:16x16:4:ffffff:000000 i:1024
req p4.create_buffer new:b4 i:0 i:16 i:16 i:64 u:0
req shm.create_pool new:p5 h:shm:checker:8x8 i:256
req p5.create_buffer new:b5 i:0 i:8 i:8 i:32 u:0
roundtrip c0
EOF
$BIN --result $OUT/pat.jsonl $OUT/pat.wlfz 2>$OUT/pat.err; rc=$?
step $([ $rc = 0 ] && grep -q '"skipped": \[\]' $OUT/pat.jsonl && grep -q '"protocol_errors": \[\]' $OUT/pat.jsonl && ! grep -q "ERROR: AddressSanitizer\|runtime error:\|LeakSanitizer" $OUT/pat.err && echo 0 || echo 1) "patterned shm fds (exit $rc)"
printf 'connect c0\nreq shm.create_pool new:p h:shm:solid:0x10:ff0000 i:0\n' > $OUT/patbad.wlfz
$BIN --result $OUT/patbad.jsonl $OUT/patbad.wlfz 2>/dev/null; rc=$?
step $([ $rc = 2 ] && grep -q '"parse_error": "line 2' $OUT/patbad.jsonl && echo 0 || echo 1) "bad shm pattern -> exit 2 (got $rc)"

# 3c2. h:udmabuf:SIZE[:BYTE] validation, missing /dev/udmabuf failure, and creation
printf 'connect c0\nreq dmabuf.add h:udmabuf:0 u:0 u:0 u:64 u:0 u:0\n' > $OUT/ubad.wlfz
$BIN --result $OUT/ubad.jsonl $OUT/ubad.wlfz 2>/dev/null; rc=$?
step $([ $rc = 2 ] && grep -q '"parse_error": "line 2: bad udmabuf size' $OUT/ubad.jsonl && echo 0 || echo 1) "h:udmabuf size 0 -> exit 2 (got $rc)"
printf 'connect c0\nbind c0 shm wl_shm 1\nreq shm.create_pool new:p h:udmabuf:4096:80 i:4096\nroundtrip c0\n' > $OUT/udma.wlfz
WLFZ_UDMABUF_DEV=/nonexistent/udmabuf $BIN --result $OUT/umiss.jsonl $OUT/udma.wlfz 2>$OUT/umiss.err; rc=$?
step $([ $rc = 2 ] && grep -q '"parse_error": "line 3: h:udmabuf requires /nonexistent/udmabuf:' $OUT/umiss.jsonl && grep -q 'h:udmabuf requires' $OUT/umiss.err && echo 0 || echo 1) "h:udmabuf missing device -> exit 2 (got $rc)"
if [ -r /dev/udmabuf ] && [ -w /dev/udmabuf ]; then
	$BIN --result $OUT/uok.jsonl $OUT/udma.wlfz 2>$OUT/uok.err; rc=$?
	step $([ $rc = 0 ] && grep -q '"skipped": \[\]' $OUT/uok.jsonl && ! grep -q "ERROR: AddressSanitizer\|runtime error:\|LeakSanitizer" $OUT/uok.err && echo 0 || echo 1) "h:udmabuf fd creation (exit $rc)"
fi

# 3c2b. h:syncobj[:SIGNAL_POINT] and syncobj_signal parsing, missing-device skip, and creation
printf 'connect c0\nreq syncmgr.import_timeline new:tl h:syncobj:nope\n' > $OUT/sbad1.wlfz
$BIN --result $OUT/sbad1.jsonl $OUT/sbad1.wlfz 2>/dev/null; rc=$?
step $([ $rc = 2 ] && grep -q '"parse_error": "line 2: bad syncobj point' $OUT/sbad1.jsonl && echo 0 || echo 1) "h:syncobj bad point -> exit 2 (got $rc)"
printf 'connect c0\nsyncobj_signal tl -1\n' > $OUT/sbad2.wlfz
$BIN --result $OUT/sbad2.jsonl $OUT/sbad2.wlfz 2>/dev/null; rc=$?
step $([ $rc = 2 ] && grep -q '"parse_error": "line 2: bad syncobj point' $OUT/sbad2.jsonl && echo 0 || echo 1) "syncobj_signal bad point -> exit 2 (got $rc)"
cat > $OUT/sync.wlfz <<'EOF'
connect c0
bind c0 shm wl_shm 1
req shm.create_pool new:p1 h:syncobj i:4096
req shm.create_pool new:p2 h:syncobj:5 i:4096
syncobj_signal p1 1
syncobj_signal 0 0x100000001
syncobj_signal missing_tl 1
roundtrip c0
EOF
WLFZ_DRM_RENDER_DEV=/nonexistent/renderD128 $BIN --result $OUT/smiss.jsonl $OUT/sync.wlfz 2>$OUT/smiss.err; rc=$?
step $([ $rc = 0 ] && grep -q 'skip:no_drm' $OUT/smiss.jsonl && ! grep -q '"parse_error": "' $OUT/smiss.jsonl && ! grep -q "ERROR: AddressSanitizer\|runtime error:\|LeakSanitizer" $OUT/smiss.err && echo 0 || echo 1) "h:syncobj + syncobj_signal missing device -> skip:no_drm (exit $rc)"
if [ -r /dev/dri/renderD128 ] && [ -w /dev/dri/renderD128 ]; then
	$BIN --result $OUT/sok.jsonl $OUT/sync.wlfz 2>$OUT/sok.err; rc=$?
	step $([ $rc = 0 ] && grep -q '"skipped": \[\[6, "skip:unknown_syncobj"\]\]' $OUT/sok.jsonl && ! grep -q "ERROR: AddressSanitizer\|runtime error:\|LeakSanitizer" $OUT/sok.err && echo 0 || echo 1) "h:syncobj creation + syncobj_signal (exit $rc)"
fi

# 3c2c. named shm fds (fd_shm, h:$NAME, fd_trunc, fd_grow, fd_write, fd_close)
printf 'connect c0\nfd_shm 0bad 4096\n' > $OUT/fdbad1.wlfz
$BIN --result $OUT/fdbad1.jsonl $OUT/fdbad1.wlfz 2>/dev/null; rc=$?
step $([ $rc = 2 ] && grep -q '"parse_error": "line 2' $OUT/fdbad1.jsonl && echo 0 || echo 1) "fd_shm bad name -> exit 2 (got $rc)"
printf 'connect c0\nfd_write m0 16777216 1 00\n' > $OUT/fdbad2.wlfz
$BIN --result $OUT/fdbad2.jsonl $OUT/fdbad2.wlfz 2>/dev/null; rc=$?
step $([ $rc = 2 ] && grep -q '"parse_error": "line 2: fd_write past 16MiB' $OUT/fdbad2.jsonl && echo 0 || echo 1) "fd_write past 16MiB -> exit 2 (got $rc)"
printf 'connect c0\nreq shm.create_pool new:p h:$123 i:4096\n' > $OUT/fdbad3.wlfz
$BIN --result $OUT/fdbad3.jsonl $OUT/fdbad3.wlfz 2>/dev/null; rc=$?
step $([ $rc = 2 ] && grep -q '"parse_error": "line 2: bad named fd' $OUT/fdbad3.jsonl && echo 0 || echo 1) "h:\$ bad name -> exit 2 (got $rc)"
cat > $OUT/namedfd.wlfz <<'EOF'
connect c0
bind c0 comp wl_compositor 4
bind c0 shm wl_shm 1
bind c0 wm xdg_wm_base 2
fd_shm m0 4096 80
req shm.create_pool new:p0 h:$m0 i:4096
fd_grow m0 65536 44
req p0.resize i:65536
req p0.create_buffer new:b0 i:0 i:128 i:128 i:512 u:1
req comp.create_surface new:s0
req wm.get_xdg_surface new:xs0 o:s0
req xs0.get_toplevel new:tl0
req s0.commit
roundtrip c0
req xs0.ack_configure u:$ev!:xs0.configure.0
req s0.attach o:b0 i:0 i:0
req s0.damage_buffer i:0 i:0 i:128 i:128
req s0.commit
fd_write m0 0 4096 cc
fd_write m0 0 a:deadbeef
fd_trunc m0 4096
wait 25
roundtrip c0
req s0.damage_buffer i:0 i:0 i:128 i:128
req s0.commit
fd_trunc m0 0
wait 25
roundtrip c0
fd_shm km keymap
fd_close m0
fd_trunc m0 0
req shm.create_pool new:p_closed h:$m0 i:4096
fd_trunc missing_fd 0
fd_close km
roundtrip c0
EOF
$BIN --result $OUT/namedfd.jsonl $OUT/namedfd.wlfz 2>$OUT/namedfd.err; rc=$?
step $([ $rc = 0 ] \
	&& grep -q 'skip:fd_closed' $OUT/namedfd.jsonl \
	&& grep -q 'skip:unknown_fd' $OUT/namedfd.jsonl \
	&& grep -q '"protocol_errors": \[\]' $OUT/namedfd.jsonl \
	&& ! grep -q "ERROR: AddressSanitizer\|runtime error:\|LeakSanitizer" $OUT/namedfd.err \
	&& echo 0 || echo 1) "named shm fds (shrink/grow/write/close, no client SIGBUS, exit $rc)"

# 3c3. shot: a fullscreen buffer comes back pixel for pixel; no such output -> skip
if [ "$T" = sway ]; then
	# the window of the program before never takes its size: let the layout
	# change that waits for it time out, or the image still shows that window
	sleep 0.5
	cat > $OUT/shot.wlfz <<EOF
ctl "output HEADLESS-1 mode 640x480"
ctl "output HEADLESS-1 scale 1"
connect c0
bind c0 comp wl_compositor 4
bind c0 shm wl_shm 1
bind c0 wm xdg_wm_base 2
req comp.create_surface new:s
req wm.get_xdg_surface new:xs o:s
req xs.get_toplevel new:top
req top.set_fullscreen o:null
req s.commit
roundtrip c0
req xs.ack_configure u:\$ev:xs.configure.0
req shm.create_pool new:pool h:shm:quad:640x480 i:1228800
req pool.create_buffer new:buf i:0 i:640 i:480 i:2560 u:0
req s.attach o:buf i:0 i:0
req s.commit
wait 100
roundtrip c0
req xs.ack_configure u:\$ev:xs.configure.0
req s.commit
wait 100
shot 0 $OUT/shot.ppm
shot 63 $OUT/none.ppm
EOF
	$BIN --result $OUT/shot.jsonl $OUT/shot.wlfz 2>$OUT/shot.err; rc=$?
	python3 - $OUT/shot.ppm <<'PYEOF'
import sys
d = open(sys.argv[1], "rb").read()
top = (b"\xff\0\0" * 320 + b"\0\xff\0" * 320) * 240
bottom = (b"\0\0\xff" * 320 + b"\xff\xff\0" * 320) * 240
sys.exit(d != b"P6\n640 480\n255\n" + top + bottom)
PYEOF
	img=$?
	step $([ $rc = 0 ] && [ $img = 0 ] && [ ! -e $OUT/none.ppm ] \
		&& grep -q '"skipped": \[\[[0-9]*, "skip:shot_no_output"\]\]' $OUT/shot.jsonl \
		&& ! grep -q "ERROR: AddressSanitizer\|runtime error:\|LeakSanitizer" $OUT/shot.err \
		&& echo 0 || echo 1) "shot (exit $rc)"
fi

# 3d. interactive mode (--interactive) and mark op
cat > $OUT/inter.wlfz <<'EOF'
connect c0
bind c0 comp wl_compositor 4
bind c0 shm wl_shm 1
bind c0 wm xdg_wm_base 2
mark bound
req shm.create_pool new:pool h:shm:quad:16x16 i:1024
req pool.create_buffer new:buf i:0 i:16 i:16 i:64 u:0
req comp.create_surface new:s
req wm.get_xdg_surface new:xs o:s
req xs.get_toplevel new:tl
req s.commit
mark configured c0
req xs.ack_configure u:$ev!:xs.configure.0
req s.attach o:buf i:0 i:0
req s.damage i:0 i:0 i:16 i:16
req s.commit
mark mapped
EOF
$BIN --interactive --result $OUT/inter.jsonl < $OUT/inter.wlfz > $OUT/inter.out 2>$OUT/inter.err; rc=$?
step $([ $rc = 0 ] \
	&& grep -q '^wlfz-mark bound$' $OUT/inter.out \
	&& grep -q '^wlfz-mark configured$' $OUT/inter.out \
	&& grep -q '^wlfz-mark mapped$' $OUT/inter.out \
	&& grep -q '^wlfz-ev c0 xs xdg_surface#[0-9]*\.configure(' $OUT/inter.out \
	&& grep -q '^wlfz-obj c0 tl xdg_toplevel#' $OUT/inter.out \
	&& grep -q '^wlfz-result ' $OUT/inter.out \
	&& grep -q '"skipped": \[\]' $OUT/inter.jsonl \
	&& grep -q '"protocol_errors": \[\]' $OUT/inter.jsonl \
	&& ! grep -q "ERROR: AddressSanitizer\|runtime error:\|LeakSanitizer" $OUT/inter.err \
	&& echo 0 || echo 1) "interactive mode and mark op (exit $rc)"

# 3e. interactive mode with chunked stdin (live round-trip between chunks)
python3 - "$BIN" <<'PYEOF'
import subprocess, sys
p = subprocess.Popen([sys.argv[1], "--interactive"],
                     stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                     stderr=subprocess.PIPE, text=True)
def wait_mark(name):
    lines = []
    for line in p.stdout:
        line = line.rstrip("\n")
        lines.append(line)
        if line == f"wlfz-mark {name}":
            return lines
    raise AssertionError(f"EOF before mark {name}")

p.stdin.write("connect c0\nbind c0 comp wl_compositor 4\nmark m1\n")
p.stdin.flush()
l1 = wait_mark("m1")
assert any(l.startswith("wlfz-obj c0 comp wl_compositor#") for l in l1), l1
p.stdin.write("req comp.create_surface new:s\nmark m2\n")
p.stdin.flush()
l2 = wait_mark("m2")
assert any(l.startswith("wlfz-obj c0 s wl_surface#") for l in l2), l2
p.stdin.close()
rest = p.stdout.read()
assert "wlfz-result " in rest, rest
assert p.wait(timeout=5) == 0
PYEOF
step $? "interactive chunked stdin + live mark sync"

# 3f. sendsize hold parses and rejects invalid trailing token
printf 'connect c0\nsendsize c0 65536 hold\ndrain\n' > $OUT/shold.wlfz
$BIN --result $OUT/shold.jsonl $OUT/shold.wlfz 2>$OUT/shold.err; rc=$?
step $([ $rc = 0 ] && grep -q '"skipped": \[\]' $OUT/shold.jsonl && grep -q '"protocol_errors": \[\]' $OUT/shold.jsonl && ! grep -q "ERROR: AddressSanitizer\|runtime error:\|LeakSanitizer" $OUT/shold.err && echo 0 || echo 1) "sendsize hold + drain (exit $rc)"
printf 'connect c0\nsendsize c0 65536 bogus\n' > $OUT/sholdbad.wlfz
$BIN --result $OUT/sholdbad.jsonl $OUT/sholdbad.wlfz 2>/dev/null; rc=$?
step $([ $rc = 2 ] && grep -q '"parse_error": "line 2' $OUT/sholdbad.jsonl && echo 0 || echo 1) "bad sendsize trailing token -> exit 2 (got $rc)"

# 3g. server_objs reports adopted cN_IFACE_K names (preserved across disconnect)
cat > $OUT/srv.wlfz <<'EOF'
connect c0
bind c0 om zwlr_output_manager_v1 4
roundtrip c0
disconnect c0
EOF
$BIN --result $OUT/srv.jsonl $OUT/srv.wlfz 2>$OUT/srv.err; rc=$?
step $([ $rc = 0 ] \
	&& python3 -c 'import json, sys; d = json.load(open(sys.argv[1])); objs = d.get("server_objs"); assert isinstance(objs, list) and "c0_zwlr_output_head_v1_0" in objs and "c0_zwlr_output_mode_v1_0" in objs and len(objs) == len(set(objs)), objs' $OUT/srv.jsonl \
	&& ! grep -q "ERROR: AddressSanitizer\|runtime error:\|LeakSanitizer" $OUT/srv.err \
	&& echo 0 || echo 1) "server_objs reports adopted cN_IFACE_K (exit $rc)"

# 4. compositor gone -> exit 3
WAYLAND_DISPLAY=wayland-nonexistent $BIN --result $OUT/nc.jsonl examples/xdg_toplevel_shm.wlfz 2>/dev/null; rc=$?
step $([ $rc = 3 ] && grep -q '"connect_failed": true' $OUT/nc.jsonl && echo 0 || echo 1) "connect failure -> exit 3 (got $rc)"

# 5. hung compositor -> exit 5 within the 5 s budget (+slack)
trap 'kill -CONT $WLFZ_COMPOSITOR_PID 2>/dev/null' EXIT
kill -STOP $WLFZ_COMPOSITOR_PID
T0=$(date +%s%N)
$BIN --result $OUT/hang.jsonl examples/xdg_toplevel_shm.wlfz 2>/dev/null; rc=$?
T1=$(( ($(date +%s%N) - T0) / 1000000 ))
kill -CONT $WLFZ_COMPOSITOR_PID
step $([ $rc = 5 ] && [ $T1 -lt 6500 ] && grep -q '"timeout": true' $OUT/hang.jsonl && echo 0 || echo 1) "hung compositor -> exit 5 in ${T1} ms (got $rc)"

# 6. the compositor survived everything
sleep 0.2
step $(kill -0 $WLFZ_COMPOSITOR_PID 2>/dev/null && echo 0 || echo 1) "compositor still alive"
rm -rf $OUT
[ $FAIL = 0 ] && echo "ALL PASS" || echo "SOME FAILED"
exit $FAIL

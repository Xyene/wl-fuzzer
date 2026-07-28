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

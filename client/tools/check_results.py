#!/usr/bin/env python3
"""Check wlfz-client JSON Lines results of the examples (used by test.sh).

check_results.py RESULTS.jsonl [TARGET_CHECKS.py]: a target's examples come
with their own CHECKS dict (targets/<name>/examples/checks.py)."""
import json
import os
import runpy
import sys

REQUIRED = ["program", "ops_total", "ops_executed", "skipped", "degraded",
            "protocol_errors", "events_received", "timeout", "connect_failed", "elapsed_ms"]


def skips(r):
    return [s for _, s in r["skipped"]]


def perr(r, client=None):
    return [p for p in r["protocol_errors"] if client is None or p["client"] == client]


def clean(r):
    return not r["protocol_errors"] and not r["skipped"] and not r["client_dead"] \
        and r["ops_executed"] == r["ops_total"]


CHECKS = {
    "xdg_toplevel_shm": lambda r: skips(r) == ["skip:stale"] and not r["protocol_errors"]
        and not r["client_dead"] and r["events_received"] > 20 and not r["degraded"],
    "rawreq_use_after_destroy": lambda r: skips(r) == ["skip:dead", "skip:conn_dead"]
        and len(perr(r)) == 1 and perr(r)[0]["interface"] == "wl_display"
        and "invalid object" in perr(r)[0]["message"],
    "raw_garbage": lambda r: sorted(p["client"] for p in perr(r)) == ["c0", "c1"]
        and r["tainted"] == ["c0", "c1"] and not r["skipped"],
    "bind_version_violation": lambda r: len(perr(r)) == 1
        and perr(r)[0]["interface"] == "wl_registry" and "invalid version" in perr(r)[0]["message"]
        and perr(r)[0]["op_index"] == 4,
    "invalid_request": lambda r: set(skips(r)) == {"skip:argc", "skip:argtype", "skip:null",
        "skip:iface", "skip:no_request", "skip:unknown_name", "skip:since"}
        and len(perr(r)) == 1 and perr(r)[0]["interface"] == "xdg_wm_base"
        and "serial" in perr(r)[0]["message"] and not r["client_dead"],
    "two_client_data_device": lambda r: clean(r) and r["events_received"] > 60,
    # set_available_actions: skip:since, or skip:no_request with protocol
    # XMLs older than the request
    "all_kinds": lambda r: sorted(p["client"] for p in perr(r)) == ["c0", "c1", "c2", "c3"]
        and ("skip:since" in skips(r) or "skip:no_request" in skips(r))
        and not r["client_dead"],
    "rawreq_wrong_types": lambda r: sorted(p["client"] for p in perr(r)) == ["c0", "c1", "c2", "c3"]
        and skips(r) == ["skip:since"] and not r["client_dead"],
}


def main():
    path = sys.argv[1]
    if len(sys.argv) > 2 and os.path.exists(sys.argv[2]):
        CHECKS.update(runpy.run_path(sys.argv[2], init_globals={
            "skips": skips, "perr": perr, "clean": clean})["CHECKS"])
    bad = 0
    seen = set()
    with open(path) as f:
        for line in f:
            r = json.loads(line)
            name = r["program"].rsplit("/", 1)[-1].removesuffix(".wlfz")
            seen.add(name)
            miss = [k for k in REQUIRED if k not in r]
            ok = not miss and not r["timeout"] and not r["connect_failed"] \
                and r["parse_error"] is None and CHECKS.get(name, lambda r: True)(r)
            print(f"{'PASS' if ok else 'FAIL'} {name}: {r['ops_executed']}/{r['ops_total']} ops, "
                  f"{len(r['skipped'])} skipped, {len(r['protocol_errors'])} protocol errors, "
                  f"{r['events_received']} events, {r['elapsed_ms']} ms")
            if not ok:
                bad += 1
                print("   ", json.dumps(r)[:1500])
    for name in CHECKS:
        if name not in seen:
            print(f"FAIL {name}: no result")
            bad += 1
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

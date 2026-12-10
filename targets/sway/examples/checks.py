# Result checks for targets/sway/examples (merged into client/tools/check_results.py).
CHECKS = {
    "pixel": lambda r: clean(r) and r["pixel_fail"] == [],
    "ctl_commands": lambda r: skips(r) == ["skip:ctl_denied"] * 6 and len(r["ctl_failed"]) == 1
        and not r["protocol_errors"] and not r["client_dead"],
    # with synth-input.patch only the three deliberate failures fail; without
    # it every synth command that passes the policy does
    "synth_input": lambda r: skips(r) == ["skip:ctl_denied"] * 3
        and not r["protocol_errors"] and not r["client_dead"]
        and r["ctl_failed"] in ([36, 37, 38],
                                [4, 5, 6] + list(range(21, 32)) + [36, 37, 38, 39]),
    # bindsym/bindcode/bindswitch setup + synth trigger + unbind + 6 denied binds;
    # on a build without synth-input.patch the 7 synth commands land in ctl_failed
    "bindings": lambda r: skips(r) == ["skip:ctl_denied"] * 6
        and not r["protocol_errors"] and not r["client_dead"]
        and r["ctl_failed"] in ([], [15, 16, 17, 20, 22, 23, 29]),
    # sendsize / name / connect sec / wl_fixes: all 70000 bytes arrive; the
    # sandboxed client has no screencopy; the bind after destroy_registry
    "data_flows": lambda r: skips(r) == ["skip:no_global", "skip:dead"]
        and not r["protocol_errors"] and not r["client_dead"]
        and r.get("data") == {"sent": 70000, "received": 70000},
}

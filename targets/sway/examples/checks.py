# Result checks for targets/sway/examples (merged into client/tools/check_results.py).
CHECKS = {
    "ctl_commands": lambda r: skips(r) == ["skip:ctl_denied"] * 6 and len(r["ctl_failed"]) == 1
        and not r["protocol_errors"] and not r["client_dead"],
}

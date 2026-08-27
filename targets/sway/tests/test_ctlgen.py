#!/usr/bin/env python3
"""ctlgen.py and the fixed ctl samples, without a compositor:

- every generated command (gen, gen_synth) and every sample passes the
  ctl policy (ctl_policy.c's character and word denies, then
  ctl_allowlist.txt), so the mutator never drops one;
- the generator reaches output hot-unplug (by name and as `-`),
  create_output and reload.
"""
import os
import random
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, REPO)

from targets.sway import ctlgen  # noqa: E402
import targets  # noqa: E402

FAIL = 0


def check(name, cond, detail=""):
    global FAIL
    print(("ok   " if cond else "FAIL ") + name + ("" if cond else "  " + str(detail)))
    if not cond:
        FAIL += 1


# ctl_policy.c deny_words
DENY = ("exec", "exit", "bind", "include", "swaybg", "swaynag",
        "for_window", "bar", " bg ", "background", "input ")
ALLOW = [re.compile("^(%s)$" % p)
         for p in targets.ctl_policy_regexes(targets.load("sway"))]


def policy_ok(cmd):
    """ctl_policy.c target_ctl_allowed in Python."""
    if not cmd or len(cmd) > 1024 or any(ord(c) < 0x20 or ord(c) >= 0x7f or c in ";,"
                                         for c in cmd):
        return False
    if any(w in cmd for w in DENY):
        return False
    return any(r.match(cmd) for r in ALLOW)


r = random.Random(1)
gen = [ctlgen.gen(r) for _ in range(20000)]
syn = [ctlgen.gen_synth(r) for _ in range(20000)]
bad = sorted({c for c in gen + syn if not policy_ok(c)})
check("generated_commands_pass_policy (%d)" % len(gen + syn), not bad, bad[:10])

os.environ["WLFZ_SWAY_SYNTH"] = "1"
samples = targets.load("sway").ctl_samples()
bad = [c for c in samples if not policy_ok(c)]
check("samples_pass_policy (%d)" % len(samples), not bad, bad)

check("gen_unplug_focused", "output - unplug" in gen)
check("gen_unplug_named", any(re.fullmatch(r"output HEADLESS-\d+ unplug", c) for c in gen))
check("gen_create_output", "create_output" in gen)
check("gen_reload", "reload" in gen)
for c in ("output * unplug", "reload now", "output - unplug now", "[title=x] reload"):
    check("denied %r" % c, not policy_ok(c))

sys.exit(1 if FAIL else 0)

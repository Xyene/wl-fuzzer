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
from targets.sway import ctlgen_cov  # noqa: E402
import targets  # noqa: E402

FAIL = 0


def check(name, cond, detail=""):
    global FAIL
    print(("ok   " if cond else "FAIL ") + name + ("" if cond else "  " + str(detail)))
    if not cond:
        FAIL += 1


# ctl_policy.c deny_words
DENY = ("exec", "exit", "include", "swaybg", "swaybar", "status_command",
        "swaynag", "for_window", "xkb_file")
CHAIN_MAX = 3
ALLOW = [re.compile("^(%s)$" % p)
         for p in targets.ctl_policy_regexes(targets.load("sway"))]


def split_commands(cmd):
    """sway's command list: split at ',' and ';' outside double quotes;
    [] when the quotes are unbalanced."""
    parts, cur, quoted = [], "", False
    for ch in cmd:
        if ch == '"':
            quoted = not quoted
        if ch in ",;" and not quoted:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    return [] if quoted else parts + [cur]


def policy_ok(cmd):
    """ctl_policy.c target_ctl_allowed in Python."""
    if not cmd or len(cmd) > 1024 or any(ord(c) < 0x20 or ord(c) >= 0x7f for c in cmd):
        return False
    if any(w in cmd for w in DENY):
        return False
    parts = split_commands(cmd)
    return 0 < len(parts) <= CHAIN_MAX and all(any(r.match(c.strip(" ")) for r in ALLOW)
                                           for c in parts)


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
check("gen_scratchpad_mark_r1", '[con_mark="wlfz_r1"] scratchpad show' in gen)
check("gen_scratchpad_mark_r2", '[con_mark="wlfz_r2"] scratchpad show' in gen)
check("gen_scratchpad_plain", "scratchpad show" in gen)
check("gen_seat_attach_star", {"seat seat0 attach *", "seat * attach *",
                               "seat seat1 attach *"} <= set(syn))
check("gen_seat_fallback", {"seat seat1 fallback false", "seat seat0 fallback true",
                            "seat * fallback true"} <= set(syn))
for c in ("output * unplug", "reload now", "output - unplug now", "[title=x] reload",
          "kill, exec foot", "kill; kill; kill; kill", "kill,", ", kill", "kill;; kill",
          "bindsym Mod4+Control+k exec foot", "input type:keyboard xkb_file /etc/passwd",
          "bar bar-0 swaybar_command foot", "bar bar-0 status_command date",
          "bar bar-0 mode toggle", "bar wlfz-new hidden_state show",
          "output * bg /etc/passwd fill", "for_window [app_id=x] kill", 'mode "resize',
          'mode "resize; kill', "unbindsym Mod4+Return", "unbindswitch foo:on",
          "bindgesture swipe:3:up exec foot", "unbindgesture swipe:1:up",
          "input type:keyboard xkb_options altwin:swap_lalt_lwin",
          "input * events disabled", "input * events enabled",
          "input * events disabled_on_external_mouse",
          "input type:keyboard events disabled", "input type:pointer events disabled",
          "input * events toggle bogus", "input type:bogus events toggle",
          "input * events toggle enabled disabled enabled disabled",
          "input type:keyboard scroll_button_lock enabled",
          "input type:touch calibration_matrix inf 0 0 0 1 0",
          "input type:pointer scroll_factor inf"):
    check("denied %r" % c, not policy_ok(c))
for c in ("kill, kill", "[app_id=\"x\"] floating enable, move scratchpad; focus left",
          "focus left;focus right", "input type:keyboard xkb_switch_layout next",
          "input * events toggle", "input * events toggle enabled disabled",
          "input type:touchpad events toggle",
          "input type:keyboard events toggle enabled disabled_on_external_mouse disabled",
          "input type:pointer scroll_button_lock enabled",
          "input type:touchpad scroll_button_lock disabled",
          "input 0:0:wlfz_synth_ptr_0 scroll_button_lock enabled",
          "bar mode toggle bar-0", "mode default", "output * bg #222222 solid_color",
          "bindsym --locked Mod4+Control+k nop wlfz_rt0",
          "bindswitch --reload lid:on nop wlfz_rt0",
          "unbindswitch --reload lid:on",
          "bindgesture --exact swipe:3:up nop wlfz_rt1",
          "unbindgesture swipe:3:up",
          '[app_id="wlfz\\.(w0|w1)"] focus',
          '[title="(wlfz|foo)+ w[0-9]?"] floating toggle',
          '[con_mark="wlfz_r[12]"] scratchpad show'):
    check("allowed %r" % c, policy_ok(c))

cov = [ctlgen_cov.gen(r, xwl=i % 2 == 0) for i in range(20000)]
XWL_ONLY = r"\[[^]]*\b(class|instance|window_role|window_type|id)="
check("cov_no_xwayland_criteria_without_xwl",
      not any(re.search(XWL_ONLY, ctlgen_cov.gen(r)) for _ in range(5000)))
bad = sorted({c for c in cov if not policy_ok(c)})
check("cov_commands_pass_policy (%d)" % len(cov), not bad, bad[:10])
for fam, pat in (("chain_comma", r".*, ?\S.*"), ("chain_semicolon", r".*; ?\S.*"),
                 ("input", r"input .*"),
                 ("input_events_toggle", r"input (\*|type:\S+) events toggle( .*)?"),
                 ("input_scroll_button_lock", r"input \S+ scroll_button_lock (enabled|disabled)"),
                 ("bar", r"bar .*"), ("mode", r"mode .*"),
                 ("bindsym", r"bindsym .*"), ("unbind", r"unbind.*"),
                 ("bindgesture", r"bindgesture .*"), ("unbindgesture", r"unbindgesture .*"),
                 ("unbindswitch", r"unbindswitch .*"),
                 ("bg", r"output .* (bg|background) .*"), ("criteria_class", r"\[.*class=.*")):
    check("cov_gen_%s" % fam, any(re.fullmatch(pat, c) for c in cov))
check("cov_chain_max", max(len(split_commands(c)) for c in cov) == CHAIN_MAX)
check("quoted_list_value", policy_ok('input type:keyboard xkb_layout "us,de"')
      and not policy_ok("input type:keyboard xkb_layout us,de"))

sys.exit(1 if FAIL else 0)

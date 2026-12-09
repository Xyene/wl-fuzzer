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


SWAY = targets.load("sway")
CHAIN_MAX = SWAY.CTL_CHAIN_MAX
split_commands = SWAY._split_commands
policy_ok = SWAY.ctl_allowed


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
          'mode "resize; kill', "unbindsym Mod4+BogusKey", "unbindswitch foo:on",
          "bindgesture swipe:3:up exec foot", "unbindgesture swipe:1:up",
          "bindsym --whole-window button4 exec foot",
          "bindsym --whole-window button4 exit",
          "bindsym --whole-window button4 reload",
          "bindsym --whole-window button4 create_output",
          "bindsym --whole-window button4 output HEADLESS-1 power off",
          "bindsym --whole-window button4 output * dpms off",
          "bindsym --whole-window button4 output HEADLESS-1 disable",
          "bindsym --whole-window button4 output - unplug",
          "bindsym --whole-window button4 synth ptr scroll v -1",
          "bindsym --whole-window button4 bindsym Mod4+a kill",
          "bindsym --whole-window button4 unbindsym Mod4+a",
          "bindsym --whole-window button4 input * events toggle",
          "bindsym --whole-window button4 bar mode hide",
          "bindsym --input-device=bad_dev button4 kill",
          "bindsym button0 kill",
          "bindsym button10 kill",
          "bindsym Mod4+a arbitrary unknown text",
          "bindsym Mod4+a",
          "bindcode 999 kill",
          "bindswitch lid:on reload",
          "bindgesture swipe:3:up output HEADLESS-1 power off",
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
          "bindsym --whole-window button4 seat - cursor press button1",
          "bindsym --whole-window --border --exclude-titlebar --release --input-device=0:0:wlfz_synth_ptr_0 button5 floating toggle",
          "bindsym --whole-window button4 seat - cursor press button1; synth ptr move @focused:content; synth ptr scroll v -1",
          "bindsym --whole-window BTN_SIDE [app_id=\"wlfz.w0\"] focus",
          "unbindsym --whole-window --release button4",
          "bindcode --whole-window 274 seat - cursor release BTN_LEFT",
          "unbindcode --whole-window 274",
          "bindswitch --reload lid:on floating toggle",
          "unbindswitch --reload lid:on",
          "bindgesture --exact --input-device=0:0:wlfz_synth_ptr_0 swipe:3:up seat - cursor press button1",
          "unbindgesture swipe:3:up",
          '[app_id="wlfz\\.(w0|w1)"] focus',
          '[title="(wlfz|foo)+ w[0-9]?"] floating toggle',
          '[con_mark="wlfz_r[12]"] scratchpad show'):
    check("allowed %r" % c, policy_ok(c))

cov = [ctlgen_cov.gen(r, xwl=i % 2 == 0, synth=i % 3 != 0) for i in range(20000)]
XWL_ONLY = r"\[[^]]*\b(class|instance|window_role|window_type|id)="
check("cov_no_xwayland_criteria_without_xwl",
      not any(re.search(XWL_ONLY, ctlgen_cov.gen(r)) for _ in range(5000)))
check("cov_no_synth_without_synth_flag",
      not any("synth " in ctlgen_cov.gen(r, synth=False) for _ in range(5000)))
bad = sorted({c for c in cov if not policy_ok(c)})
check("cov_commands_pass_policy (%d)" % len(cov), not bad, bad[:10])
for fam, pat in (("chain_comma", r".*, ?\S.*"), ("chain_semicolon", r".*; ?\S.*"),
                 ("input", r"input .*"),
                 ("input_events_toggle", r"input (\*|type:\S+) events toggle( .*)?"),
                 ("input_scroll_button_lock", r"input \S+ scroll_button_lock (enabled|disabled)"),
                 ("bar", r"bar .*"), ("mode", r"mode .*"),
                 ("bindsym", r"bindsym .*"), ("unbind", r"unbind.*"),
                 ("bindsym_scroll_trigger", r"bindsym .* button[4-7] .*; .*synth ptr2? scroll .*"),
                 ("bindsym_mouse_trigger", r"bindsym .* (button[1-9]|BTN_\w+) .*; synth ptr2? click .*"),
                 ("bindsym_key_trigger", r"bindsym .* .*; synth kbd2? tap .*"),
                 ("bindsym_seat_cursor", r"bindsym .* seat (\*|seat0|seat1|-) cursor (press|release) .*"),
                 ("bindgesture", r"bindgesture .*"), ("unbindgesture", r"unbindgesture .*"),
                 ("unbindswitch", r"unbindswitch .*"),
                 ("bg", r"output .* (bg|background) .*"), ("criteria_class", r"\[.*class=.*")):
    check("cov_gen_%s" % fam, any(re.fullmatch(pat, c) for c in cov))
check("syn_has_bind_trigger", any(c.startswith(("bindsym ", "bindcode ", "bindswitch ", "bindgesture ")) for c in syn))
check("cov_chain_max", max(len(split_commands(c)) for c in cov) == CHAIN_MAX)
check("quoted_list_value", policy_ok('input type:keyboard xkb_layout "us,de"')
      and not policy_ok("input type:keyboard xkb_layout us,de"))

sys.exit(1 if FAIL else 0)

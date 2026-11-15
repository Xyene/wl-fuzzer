#!/usr/bin/env python3
"""Config variants (variants.py), without a compositor:

- a variant string always gives the same config, pick() is seeded;
- every command a binding or for_window rule runs passes the ctl policy
  (ctl_policy.c's character and word denies, then ctl_allowlist.txt);
- profiles set disjoint options, so every combination is valid, and no
  binding repeats one in instance.py's INPUT_CONFIG / GESTURE_CONFIG
  (sway warns about overwritten bindings);
- bad variant strings are rejected.

Live checks (sway -C and a real start) are in test_variants_live.py.
"""
import os
import random
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, REPO)

from targets.sway import variants as V  # noqa: E402
from targets.sway import instance as I  # noqa: E402
import targets  # noqa: E402

FAIL = 0
SEEDS = range(400)      # renders per profile: enough to draw every line


def check(name, cond, detail=""):
    global FAIL
    print(("ok   " if cond else "FAIL ") + name + ("" if cond else "  " + str(detail)))
    if not cond:
        FAIL += 1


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


def policy_ok(cmd, max_chain=CHAIN_MAX):
    """ctl_policy.c target_ctl_allowed in Python."""
    if not cmd or len(cmd) > 1024 or any(ord(c) < 0x20 or ord(c) >= 0x7f for c in cmd):
        return False
    if any(w in cmd for w in DENY):
        return False
    parts = split_commands(cmd)
    return 0 < len(parts) <= max_chain and all(any(r.match(c.strip(" ")) for r in ALLOW)
                                               for c in parts)


BIND = ("bindsym", "bindcode", "bindswitch", "bindgesture")
# sway's buttonN names for real buttons (cursor.c get_mouse_bindsym);
# 4-7 are the scroll axes, which have no BTN_ name
BUTTONS = {"button1": "BTN_LEFT", "button2": "BTN_MIDDLE", "button3": "BTN_RIGHT",
           "button8": "BTN_SIDE", "button9": "BTN_EXTRA"}
CONFLICT_FLAGS = {"--release", "--border", "--whole-window", "--exclude-titlebar",
                  "--locked", "--inhibited", "--exact"}


def split_binding(line):
    """bind* line -> (key, command); key identifies the binding the way
    sway's conflict check does (type, device, flags, combo)."""
    toks = line.split()
    kind, i, flags, dev = toks[0], 1, [], ""
    while toks[i].startswith("--"):
        if toks[i].startswith("--input-device="):
            dev = toks[i].split("=", 1)[1]
        elif toks[i] in CONFLICT_FLAGS:
            flags.append(toks[i])
        i += 1
    combo = toks[i]
    if kind == "bindsym":
        combo = "+".join(sorted(BUTTONS.get(k, k) for k in combo.split("+")))
    elif kind == "bindcode":
        combo = "+".join(sorted(combo.split("+")))
    return (kind, dev, tuple(sorted(flags)), combo), " ".join(toks[i + 1:])


def split_rule(line):
    """for_window/assign/no_focus [criteria] rest -> (criteria, rest)."""
    m = re.match(r"^\S+ (\[[^\]]*\])\s*(.*)$", line)
    return (m.group(1), m.group(2)) if m else (None, None)


def mode_binding(line):
    """mode [--pango_markup] NAME bind* ... -> (name, bind* line)."""
    t = line.split()[1:]
    if t[0] == "--pango_markup":
        t = t[1:]
    return t[0], " ".join(t[1:])


def option_key(line):
    t = line.split()
    if t[0] == "set":
        return ("set", t[1])
    if t[0] == "mode":
        name, b = mode_binding(line)
        return ("mode", name) + split_binding(b)[0]
    if t[0] == "bar":
        if t[1] == "id":
            return ("bar", "id")
        if t[2] in ("colors", "bindsym", "bindcode", "tray_bindsym", "tray_bindcode",
                    "output", "tray_output"):
            return tuple(t[:4])
        return tuple(t[:3])
    if t[0] in BIND:
        return split_binding(line)[0]
    if t[0] in ("for_window", "assign", "no_focus"):
        return ("rule", line)
    if t[0] == "seat" and t[2] == "attach":
        return ("seat", t[1], "attach", t[3])
    if t[0] in ("input", "seat", "output"):
        return (t[0], t[1], t[2])
    if t[0] in ("workspace", "gaps"):
        return tuple(t[:3]) if t[0] == "workspace" else tuple(t[:2])
    return (t[0],)


def lines_of(text):
    return [ln for ln in text.splitlines() if ln.strip() and not ln.startswith("#")]


# ---- determinism -------------------------------------------------------
v = "rules:5+mouse:3+bindings:9"
check("canonical_order", V.canonical(v) == "bindings:9+mouse:3+rules:5", V.canonical(v))
check("render_same", V.render(v) == V.render(V.canonical(v)) == V.render(v))
check("render_seed_matters", V.render("layout:1") != V.render("layout:2"))
check("render_default_seed", V.render("layout") == V.render("layout:0"))
check("render_empty", V.render(None) == "" and V.render("") == "")
a = [V.pick(random.Random(42), ubsan_halt=False) for _ in range(3)]
check("pick_seeded", len(set(a)) == 1, a)
r = random.Random(7)
picks = [V.pick(r, ubsan_halt=True) for _ in range(2000)]
check("pick_parses", all(V.canonical(p) == p for p in picks))
check("pick_sizes_1_to_4", {len(V.parse(p)) for p in picks} == {1, 2, 3, 4})
check("pick_no_gestures_when_ubsan_fatal",
      os.environ.get("WLFZ_SWAY_BINDGESTURE") == "1" or
      not any("gestures" in p for p in picks))
seen = {n for p in picks for n, _ in V.parse(p)}
check("pick_all_profiles", seen == set(V.PROFILES) - {"gestures", "nogestures"}, seen)
r = random.Random(7)
check("pick_gestures_when_nonfatal",
      any("gestures" in V.pick(r, ubsan_halt=False) for _ in range(200)))

# ---- bad strings -------------------------------------------------------
for bad in ("nosuch", "mouse:x", "mouse+mouse:1"):
    try:
        V.parse(bad)
        check("reject %r" % bad, False)
    except ValueError:
        check("reject %r" % bad, True)

# ---- every profile line ------------------------------------------------
per_profile = {}
for name in V.PROFILES:
    lines = set()
    for s in SEEDS:
        ls = lines_of(V.render("%s:%d" % (name, s)))
        keys = [option_key(ln) for ln in ls]
        if len(keys) != len(set(keys)):
            check("%s:%d no repeated option" % (name, s), False, ls)
        lines.update(ls)
    per_profile[name] = lines
    print("     %-9s %3d distinct lines" % (name, len(lines)))

bad_cmds = []
ncmds = 0
for name, lines in per_profile.items():
    varmap = {}
    for ln in lines:
        if ln.startswith("set $"):
            parts = ln.split(None, 2)
            if len(parts) == 3:
                varmap[parts[1]] = parts[2]
    for ln in lines:
        exp = ln
        for k in sorted(varmap, key=len, reverse=True):
            exp = exp.replace(k, varmap[k])
        t = exp.split()[0]
        if t in BIND:
            cmd = split_binding(exp)[1]
        elif t == "mode":
            cmd = split_binding(mode_binding(exp)[1])[1]
        elif t == "for_window":
            cmd = split_rule(exp)[1]
            ncmds += 1
            if not policy_ok(cmd, max_chain=6):
                bad_cmds.append((name, ln))
            continue
        else:
            continue
        ncmds += 1
        if not policy_ok(cmd):
            bad_cmds.append((name, ln))
check("commands_pass_ctl_policy (%d)" % ncmds, not bad_cmds, bad_cmds)
check("rules_parse", all(split_rule(ln)[0] for ln in per_profile["rules"]
                         if ln.split()[0] in ("for_window", "assign", "no_focus")))
chained = [ln for ln in per_profile["rules"]
           if ln.startswith('for_window [app_id="wlfz.w') and "floating enable, resize set " in ln]
check("rules_chained_for_window_ppt", any(" ppt " in ln for ln in chained))
check("rules_chained_for_window_px", any(" ppt " not in ln for ln in chained))
check("rules_chained_for_window_scratchpad", any("move scratchpad" in ln for ln in chained))
check("rules_chained_for_window_mark", any("mark wlfz_r" in ln for ln in chained))

keysets = {n: {option_key(ln) for ln in ls} - {("rule", ln) for ln in ls}
           for n, ls in per_profile.items()}
names = list(keysets)
for i, x in enumerate(names):
    for y in names[i + 1:]:
        both = keysets[x] & keysets[y]
        check("disjoint %s/%s" % (x, y), not both, sorted(both)[:5])

base = I.INPUT_CONFIG + I.GESTURE_CONFIG
base_binds = {split_binding(ln)[0] for ln in lines_of(base) if ln.split()[0] in BIND}
mine = {k for ks in keysets.values() for k in ks if k[0] in BIND}
check("no_base_binding_overwritten", not (mine & base_binds), sorted(mine & base_binds))

# layout: titlebar_border_thickness at most the vertical titlebar padding
bad_tb = []
for s in SEEDS:
    ls = lines_of(V.render("layout:%d" % s))
    pad = [int(ln.split()[-1]) for ln in ls if ln.startswith("titlebar_padding ")]
    tb = [int(ln.split()[1]) for ln in ls if ln.startswith("titlebar_border_thickness ")]
    if tb and tb[0] > (pad[0] if pad else 4):
        bad_tb.append(s)
check("titlebar_border_within_padding", not bad_tb, bad_tb[:5])

# seats: all devices on seat0 or on every seat, next to seat1's devices
star = [ln for ln in per_profile["seats"] if ln.endswith(" attach *")]
check("seats_attach_star", sorted(star) == ["seat * attach *", "seat seat0 attach *"], star)
check("seats_attach_fallback_allowed",
      all(policy_ok(ln) for ln in per_profile["seats"]
          if " attach " in ln or " fallback " in ln))
check("seats_seat1_fallback_false", "seat seat1 fallback false" in per_profile["seats"])
star_seeds = [s for s in SEEDS if " attach *" in V.render("seats:%d" % s)]
check("seats_attach_star_with_seat1",
      star_seeds and all("seat seat1 attach " in V.render("seats:%d" % s) for s in star_seeds))

# output modes: the real ones the ctl allowlist has
outs = [ln for ln in per_profile["outputs"] if " mode " in ln]
check("output_modes_allowed", all(policy_ok(ln) for ln in outs), outs)
check("outputs_has_modeline", any(" modeline " in ln for ln in per_profile["outputs"]))
check("outputs_has_icc", any(" color_profile icc " in ln for ln in per_profile["outputs"]))
check("outputs_no_icc_without_lcms2",
      not any(" color_profile icc " in V.render("outputs:%d" % s, lcms2=False) for s in range(50)))
check("input_has_xkb_file", any(" xkb_file " in ln for ln in per_profile["input"]))
check("input_has_three_finger_drag", any(" three_finger_drag " in ln for ln in per_profile["input"]))
check("input_has_clickfinger_button_map",
      any(" clickfinger_button_map " in ln for ln in per_profile["input"]))
check("input_has_wildcard", any(ln.startswith("input * ") for ln in per_profile["input"]))
check("bar_has_id", any(ln.startswith("bar id ") for ln in per_profile["bar"]))
check("bar_has_tray_output", any(" tray_output " in ln for ln in per_profile["bar"]))
check("bar_has_tray_bind", any(" tray_bindsym " in ln for ln in per_profile["bar"])
      and any(" tray_bindcode " in ln for ln in per_profile["bar"]))
check("bar_has_tray_padding", any(" tray_padding " in ln for ln in per_profile["bar"]))
check("vars_has_exec_always", any(ln.startswith("exec_always ") for ln in per_profile["vars"]))

print("\nFAILS:", FAIL)
sys.exit(1 if FAIL else 0)

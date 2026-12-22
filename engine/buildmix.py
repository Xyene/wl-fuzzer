"""Multi-build campaign configuration (--build-mix / --build-shares).

Parses named build slots, allocates workers and per-worker feature splits
(--x11-workers, --ndebug-workers, --config-variant-workers, --nogesture-workers,
--fast-txn-workers, --state-feedback-workers) proportionally across builds, and
maps coverage workers to per-binary virgin maps so builds with different
compiled code never share edge positions.
"""
from __future__ import annotations

import inspect
import os
import re

import targets
from harness.targetspec import TargetSpec

SLOT_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")


class BuildSlot:
    """One named build entry in --build-mix."""

    __slots__ = ("name", "builds_dir", "root", "build", "weight",
                 "spec", "x11_spec", "x11_same_install", "ndebug_spec")

    def __init__(self, name, build, spec, builds_dir=None, root=None, weight=1.0,
                 x11_spec=None, x11_same_install=False, ndebug_spec=None):
        self.name = name
        self.builds_dir = builds_dir
        self.root = root
        self.build = build
        self.weight = float(weight)
        self.spec = spec
        self.x11_spec = x11_spec
        self.x11_same_install = bool(x11_same_install)
        self.ndebug_spec = ndebug_spec

    def to_cross_dict(self):
        """Serializable description for cross-build replay in worker processes."""
        return {
            "name": self.name,
            "build": self.build,
            "spec": self.spec.to_json(),
            "x11_spec": self.x11_spec.to_json() if self.x11_spec is not None else None,
            "ndebug_spec": self.ndebug_spec.to_json() if self.ndebug_spec is not None else None,
        }


def _call_build_hook(fn, build, builds_dir=None, require_same=None):
    """Call a target's x11_build / ndebug_build hook, passing optional kwargs
    only if the hook accepts them."""
    if fn is None or not build:
        return None
    sig = inspect.signature(fn)
    kw = {}
    if builds_dir is not None and "builds_dir" in sig.parameters:
        kw["builds_dir"] = builds_dir
    elif builds_dir is not None:
        return None
    if require_same is not None and "require_same" in sig.parameters:
        kw["require_same"] = require_same
    return fn(build, **kw)


def _call_build_root(fn, build, builds_dir=None):
    if fn is None or not build:
        return None
    sig = inspect.signature(fn)
    if builds_dir is not None and "builds_dir" in sig.parameters:
        return fn(build, builds_dir=builds_dir)
    return fn(build) if builds_dir is None else None


def _parse_entry(raw, base_spec, mock=False):
    raw = raw.strip()
    if "=" not in raw:
        raise ValueError("expected NAME=PATH[:BUILD][@WEIGHT], got %r" % raw)
    name, val = raw.split("=", 1)
    name = name.strip()
    val = val.strip()
    if not name or not SLOT_NAME_RE.match(name):
        raise ValueError("invalid build name %r (use letters, digits, ._-)" % name)
    weight = 1.0
    if "@" in val:
        v_head, w_str = val.rsplit("@", 1)
        try:
            weight = float(w_str)
        except ValueError:
            raise ValueError("invalid weight %r in %r" % (w_str, raw))
        if not (weight > 0) or weight != weight or weight == float("inf"):
            raise ValueError("weight must be finite and > 0 in %r" % raw)
        val = v_head.strip()
    if not val:
        raise ValueError("missing build value for %r" % name)

    if ":" in val:
        path_part, build_name = val.rsplit(":", 1)
        path_part = path_part.strip() or None
        build_name = build_name.strip() or base_spec.build or ("mock" if mock else None)
    elif "/" in val or (not mock and os.path.exists(val)):
        path_part = val
        build_name = base_spec.build
    else:
        path_part = None
        build_name = val

    if not build_name and not path_part:
        raise ValueError("build %r needs a path or build name" % name)

    is_mock = bool(mock or build_name == "mock")
    t = base_spec.module()
    br_fn = getattr(t, "build_root", None)
    builds_dir = None
    root = None

    if is_mock:
        build_name = build_name or "mock"
        spec = base_spec.with_build(build_name, root=None)
    elif path_part:
        ap = os.path.abspath(path_part)
        if os.path.isdir(os.path.join(ap, "bin")):
            root = ap
        elif br_fn and build_name:
            builds_dir = ap
            root = _call_build_root(br_fn, build_name, builds_dir=builds_dir)
        else:
            root = ap
        spec = base_spec.with_build(build_name, root=root)
    else:
        spec = base_spec.with_build(build_name, root=None)

    # Optional companion -xwl and -ndebug builds for this slot
    x11_spec = None
    x11_same = False
    ndebug_spec = None
    if build_name and (builds_dir is not None or root is None):
        xfn = getattr(t, "x11_build", None)
        xb_same = _call_build_hook(xfn, build_name, builds_dir=builds_dir, require_same=True)
        if xb_same:
            x11_same = True
            xr = _call_build_root(br_fn, xb_same, builds_dir=builds_dir) if builds_dir else None
            x11_spec = base_spec.with_build(xb_same, root=xr)
        else:
            xb_sep = _call_build_hook(xfn, build_name, builds_dir=builds_dir, require_same=False)
            if xb_sep:
                x11_same = False
                xr = _call_build_root(br_fn, xb_sep, builds_dir=builds_dir) if builds_dir else None
                x11_spec = base_spec.with_build(xb_sep, root=xr)
        nfn = getattr(t, "ndebug_build", None)
        nb = _call_build_hook(nfn, build_name, builds_dir=builds_dir)
        if nb:
            nr = _call_build_root(br_fn, nb, builds_dir=builds_dir) if builds_dir else None
            ndebug_spec = base_spec.with_build(nb, root=nr)

    return BuildSlot(name=name, build=build_name, spec=spec, builds_dir=builds_dir,
                     root=root, weight=weight, x11_spec=x11_spec,
                     x11_same_install=x11_same, ndebug_spec=ndebug_spec)


def _apply_shares(slots, shares_spec):
    if not shares_spec:
        return
    raw = shares_spec.strip()
    if not raw:
        return
    if "=" in raw:
        by_name = {s.name: s for s in slots}
        for part in raw.split(","):
            part = part.strip()
            if not part:
                continue
            if "=" not in part:
                raise ValueError("expected NAME=WEIGHT in --build-shares, got %r" % part)
            k, v = part.split("=", 1)
            k = k.strip()
            if k not in by_name:
                raise ValueError("unknown build %r in --build-shares (known: %s)"
                                 % (k, ", ".join(by_name)))
            try:
                w = float(v.strip())
            except ValueError:
                raise ValueError("invalid weight %r in --build-shares" % v)
            if not (w > 0) or w != w or w == float("inf"):
                raise ValueError("--build-shares weight must be finite and > 0 (got %r)" % v)
            by_name[k].weight = w
    else:
        sep = ":" if (":" in raw and "," not in raw) else ","
        parts = [p.strip() for p in raw.split(sep) if p.strip()]
        if len(parts) != len(slots):
            raise ValueError("--build-shares has %d weight(s), expected %d (matching --build-mix)"
                             % (len(parts), len(slots)))
        for s, v in zip(slots, parts):
            try:
                w = float(v)
            except ValueError:
                raise ValueError("invalid weight %r in --build-shares" % v)
            if not (w > 0) or w != w or w == float("inf"):
                raise ValueError("--build-shares weight must be finite and > 0 (got %r)" % v)
            s.weight = w


def parse_build_mix(raw_entries, base_spec, shares_spec=None, mock=False, verify_roots=True):
    """Parse --build-mix entries (repeatable and/or comma-separated) and optional
    --build-shares into a list of BuildSlot objects."""
    items = []
    for entry in raw_entries or ():
        for part in entry.split(","):
            part = part.strip()
            if part:
                items.append(part)
    if not items:
        raise ValueError("--build-mix requires at least one NAME=PATH[:BUILD] entry")
    slots = []
    seen = set()
    for item in items:
        slot = _parse_entry(item, base_spec, mock=mock)
        if slot.name in seen:
            raise ValueError("duplicate build name %r in --build-mix" % slot.name)
        seen.add(slot.name)
        if verify_roots and not (mock or slot.build == "mock") and slot.root:
            if not os.path.isdir(slot.root):
                raise ValueError("build %r install root does not exist: %s"
                                 % (slot.name, slot.root))
        slots.append(slot)
    _apply_shares(slots, shares_spec)
    return slots


def allocate_counts(total, weights, caps=None, min_one=False):
    """Distribute integer `total` across slots proportionally to `weights`
    using Hamilton (largest-remainder) apportionment, honoring optional `caps`
    and optional `min_one` (give each eligible slot at least 1 when possible)."""
    n = len(weights)
    if n == 0 or total <= 0:
        return [0] * n
    caps = [total if c is None else max(0, int(c)) for c in (caps or [total] * n)]
    eff_w = [float(w) if (w > 0 and caps[i] > 0) else 0.0 for i, w in enumerate(weights)]
    elig = [i for i, w in enumerate(eff_w) if w > 0]
    if not elig:
        raise ValueError("no eligible build slots with capacity")
    if sum(caps[i] for i in elig) < total:
        raise ValueError("requested %d exceeds total capacity %d"
                         % (total, sum(caps[i] for i in elig)))

    wsum = sum(eff_w[i] for i in elig)
    quotas = [total * eff_w[i] / wsum if eff_w[i] > 0 else 0.0 for i in range(n)]
    lo = [0] * n
    if min_one and total >= len(elig):
        for i in elig:
            lo[i] = 1
    counts = [min(caps[i], max(lo[i], int(quotas[i]))) for i in range(n)]
    rem = total - sum(counts)
    while rem > 0:
        cand = [i for i in elig if counts[i] < caps[i]]
        if not cand:
            break
        best = max(cand, key=lambda i: (quotas[i] - counts[i], -i))
        counts[best] += 1
        rem -= 1
    while rem < 0:
        cand = [i for i in elig if counts[i] > lo[i]]
        if not cand:
            break
        worst = min(cand, key=lambda i: (quotas[i] - counts[i], i))
        counts[worst] -= 1
        rem += 1
    return counts


def safe_map_name(name):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", str(name))


def virgin_paths(out, map_name=None):
    """(virgin_bin_path, virgin_meta_path) for a single-build or named map."""
    if not map_name:
        return os.path.join(out, "virgin.bin"), os.path.join(out, "virgin.json")
    s = safe_map_name(map_name)
    return (os.path.join(out, "virgin-%s.bin" % s),
            os.path.join(out, "virgin-%s.json" % s))


def install_fp_for(spec, mock=False):
    if mock or spec.build == "mock":
        return None
    t = targets.load(spec.target)
    fn = getattr(t, "install_fingerprint", None)
    return fn(build=spec.build, root=spec.root) if fn else None


def plan_workers(slots, workers, x11_workers=None, ndebug_workers=None,
                 config_variants=False, config_variant_workers=None,
                 nogesture_workers=None, fast_txn_workers=0, fast_txn_ms=40,
                 max_wait_ms=None, state_feedback="off", state_feedback_workers=None,
                 lsan_worker=False, ipcsub_workers=None, no_cov=False, mock=False,
                 fingerprint_fn=None):
    """Build per-worker plans and coverage map descriptors for a --build-mix run.

    Returns (plans, map_specs):
      plans: list of dicts (len == workers), one per worker wid=0..workers-1
      map_specs: list of dicts, one per distinct coverage virgin map:
        {"id", "name", "slot", "spec", "fp", "install_fp", "primers", "wids"}
    """
    n_slots = len(slots)
    weights = [s.weight for s in slots]
    slot_counts = allocate_counts(workers, weights, min_one=(workers >= n_slots))

    # Assign contiguous worker IDs per slot
    slot_wids = []
    cur = 0
    for cnt in slot_counts:
        slot_wids.append(list(range(cur, cur + cnt)))
        cur += cnt

    # X11 split across slots that have an X11 build installed
    x_counts = [0] * n_slots
    if x11_workers:
        xcaps = [slot_counts[i] if slots[i].x11_spec is not None else 0 for i in range(n_slots)]
        if sum(xcaps) < x11_workers or x11_workers < 0:
            raise ValueError("--x11-workers %d exceeds available X11 worker slots (%d)"
                             % (x11_workers, sum(xcaps)))
        x_counts = allocate_counts(x11_workers, [slot_counts[i] for i in range(n_slots)],
                                   caps=xcaps, min_one=(x11_workers >= sum(1 for c in xcaps if c > 0)))

    # Variant split across slots
    v_counts = [0] * n_slots
    if config_variants:
        if config_variant_workers is None:
            v_counts = list(slot_counts)
        elif config_variant_workers > 0:
            v_counts = allocate_counts(config_variant_workers,
                                       [slot_counts[i] for i in range(n_slots)],
                                       caps=slot_counts,
                                       min_one=(config_variant_workers >= sum(1 for c in slot_counts if c > 0)))

    # NDEBUG split across slots with an NDEBUG build installed, keeping slot's
    # first worker (coverage primer) and X11 / variant slots intact
    nd_counts = [0] * n_slots
    if ndebug_workers:
        nd_caps = [
            max(0, slot_counts[i] - max(1, x_counts[i]) - v_counts[i])
            if (slots[i].ndebug_spec is not None and slot_counts[i] > 0) else 0
            for i in range(n_slots)
        ]
        if sum(nd_caps) < ndebug_workers or ndebug_workers < 0:
            raise ValueError("--ndebug-workers %d exceeds available NDEBUG worker slots (%d)"
                             % (ndebug_workers, sum(nd_caps)))
        nd_counts = allocate_counts(ndebug_workers, [slot_counts[i] for i in range(n_slots)],
                                    caps=nd_caps)

    # Nogesture split across slots (skip each slot's worker 0 so primer keeps gestures)
    ng_wids = set()
    if nogesture_workers:
        ng_caps = [max(0, slot_counts[i] - 1) for i in range(n_slots)]
        tot_cap = sum(ng_caps)
        n_ng = min(nogesture_workers, tot_cap)
        if n_ng > 0:
            ng_counts = allocate_counts(n_ng, [slot_counts[i] for i in range(n_slots)], caps=ng_caps)
            for i, cnt in enumerate(ng_counts):
                wids = slot_wids[i]
                order = [wids[j] for j in range(1, len(wids), 2)] + [wids[j] for j in range(2, len(wids), 2)]
                ng_wids.update(order[:cnt])

    # Fast-txn split across slots (spread evenly within each slot)
    ft_wids = set()
    if fast_txn_workers:
        ft_counts = allocate_counts(fast_txn_workers, [slot_counts[i] for i in range(n_slots)],
                                    caps=slot_counts)
        for i, cnt in enumerate(ft_counts):
            wids = slot_wids[i]
            n_s = len(wids)
            for j, wid in enumerate(wids):
                if n_s and (j * cnt) // n_s != ((j + 1) * cnt) // n_s:
                    ft_wids.add(wid)

    # Passive IPC subscriber split across slots (spread evenly within each slot;
    # None means target does not configure ipcsub per worker)
    ipc_wids = None
    if ipcsub_workers is not None:
        if not (0 <= ipcsub_workers <= workers):
            raise ValueError("--ipcsub-workers %d out of range 0..%d" % (ipcsub_workers, workers))
        ipc_wids = set()
        if ipcsub_workers > 0:
            ipc_counts = allocate_counts(
                ipcsub_workers, [slot_counts[i] for i in range(n_slots)],
                caps=slot_counts,
                min_one=(ipcsub_workers >= sum(1 for c in slot_counts if c > 0)))
            for i, cnt in enumerate(ipc_counts):
                wids = slot_wids[i]
                n_s = len(wids)
                for j, wid in enumerate(wids):
                    if n_s and (j * cnt) // n_s != ((j + 1) * cnt) // n_s:
                        ipc_wids.add(wid)

    # Build worker plans + assign coverage maps
    plans = [None] * workers
    map_by_name = {}
    map_specs = []
    sf_wids_by_slot = [[] for _ in range(n_slots)]

    for si, slot in enumerate(slots):
        wids = slot_wids[si]
        n_s = len(wids)
        xc = x_counts[si]
        vc = v_counts[si]
        ndc = nd_counts[si]
        nd_hi = n_s - (vc if config_variants and config_variant_workers is not None else 0)
        nd_lo = nd_hi - ndc

        for j, wid in enumerate(wids):
            is_x11 = j < xc
            is_ndebug = nd_lo <= j < nd_hi
            is_variant = bool(config_variants and (
                config_variant_workers is None or j >= n_s - vc))

            if is_ndebug:
                w_spec = slot.ndebug_spec
                w_cov = not no_cov
                map_name = slot.name + "-ndebug"
                role = "ndebug"
            elif is_x11:
                w_spec = slot.x11_spec
                w_cov = not no_cov
                map_name = slot.name if slot.x11_same_install else (slot.name + "-xwl")
                role = "normal" if slot.x11_same_install else "x11"
            else:
                w_spec = slot.spec
                w_cov = not no_cov
                map_name = slot.name
                role = "normal"

            if w_cov:
                if not is_ndebug:
                    sf_wids_by_slot[si].append(wid)
                if map_name not in map_by_name:
                    fp = fingerprint_fn(w_spec, mock=mock) if fingerprint_fn else None
                    m_id = len(map_specs)
                    ms = {
                        "id": m_id,
                        "name": map_name,
                        "slot": slot.name,
                        "role": role,
                        "is_ndebug": bool(is_ndebug),
                        "spec": w_spec,
                        "fp": fp,
                        "install_fp": install_fp_for(w_spec, mock=mock),
                        "primers": [],
                        "wids": [],
                    }
                    map_by_name[map_name] = ms
                    map_specs.append(ms)
                ms = map_by_name[map_name]
                map_id = ms["id"]
                ms["wids"].append(wid)
            else:
                map_id = None
                map_name = None

            plans[wid] = {
                "wid": wid,
                "slot": slot,
                "build_name": slot.name,
                "spec": w_spec,
                "build": w_spec.build,
                "is_x11": is_x11,
                "is_ndebug": is_ndebug,
                "is_variant": is_variant,
                "nogesture": wid in ng_wids,
                "txn_timeout": fast_txn_ms if wid in ft_wids else None,
                "coverage": w_cov,
                "map_id": map_id,
                "map_name": map_name,
                "state_feedback": False,
                "lsan": False,
                "ipcsub": (wid in ipc_wids) if ipc_wids is not None else None,
            }

    # State-feedback workers: spread proportionally across slots' non-ndebug
    # coverage workers (ndebug workers focus on edge coverage only)
    if state_feedback != "off":
        if state_feedback_workers is None:
            for p in plans:
                if not p["is_ndebug"]:
                    p["state_feedback"] = True
        elif state_feedback_workers > 0:
            sf_caps = [len(sf_wids_by_slot[i]) for i in range(n_slots)]
            sf_total = min(state_feedback_workers, sum(sf_caps))
            if sf_total > 0:
                sf_counts = allocate_counts(sf_total, [len(sf_wids_by_slot[i]) for i in range(n_slots)],
                                            caps=sf_caps)
                for si, cnt in enumerate(sf_counts):
                    for wid in sf_wids_by_slot[si][:cnt]:
                        plans[wid]["state_feedback"] = True

    # LSan worker: last non-ndebug worker of the primary slot (or any slot with one)
    if lsan_worker:
        for si in range(n_slots):
            non_nd = [wid for wid in slot_wids[si] if not plans[wid]["is_ndebug"]]
            if non_nd:
                plans[non_nd[-1]]["lsan"] = True
                break

    # Primers per coverage map: non-variant workers of that map (or all if all are variant)
    for ms in map_specs:
        non_var = [(wid, plans[wid]["is_x11"]) for wid in ms["wids"] if not plans[wid]["is_variant"]]
        ms["primers"] = non_var if non_var else [(wid, plans[wid]["is_x11"]) for wid in ms["wids"]]

    return plans, map_specs


def expand_targets(slots, include_ndebug=False, include_x11=False,
                   fingerprint_fn=None, mock=False, optional_companions=False):
    """Expand BuildSlot list into per-binary target map descriptors for cmin
    and merge. Companion maps (<slot>-xwl when separate install, <slot>-ndebug)
    are added only when installed and not already named explicitly in slots."""
    out = []
    seen = set()

    def _add(name, slot_name, role, spec, optional=False):
        if name in seen:
            return
        seen.add(name)
        out.append({
            "name": name,
            "slot": slot_name,
            "role": role,
            "build": spec.build,
            "spec": spec,
            "fp": fingerprint_fn(spec, mock=mock) if fingerprint_fn else None,
            "install_fp": install_fp_for(spec, mock=mock),
            "optional": bool(optional),
        })

    for s in slots:
        _add(s.name, s.name, "normal", s.spec, optional=False)
        if include_x11 and s.x11_spec is not None and not s.x11_same_install:
            _add(s.name + "-xwl", s.name, "x11", s.x11_spec,
                 optional=optional_companions)
        if include_ndebug and s.ndebug_spec is not None:
            _add(s.name + "-ndebug", s.name, "ndebug", s.ndebug_spec,
                 optional=optional_companions)
    return out

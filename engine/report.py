"""Generate a Markdown campaign report (REPORT.md) from a campaign out/ dir.

Works for both single-build and --build-mix campaigns: includes per-build
throughput, edges, and known-crash reboot overhead, and tags every crash,
hang, state, and UBSan bucket with its build and cross-build replay status.
"""
from __future__ import annotations

import json
import os
import time


def _load(path, default=None):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def _ts(t):
    return time.strftime("%m-%d %H:%MZ", time.gmtime(t)) if t else "-"


def _bucket_rows(out_dir, sub):
    d = os.path.join(out_dir, sub)
    if not os.path.isdir(d):
        return []
    hits = _load(os.path.join(out_dir, "hits.json"), {}) or {}
    hbb = _load(os.path.join(out_dir, "hits_by_build.json"), {}) or {}
    rows = []
    for k in os.listdir(d):
        bdir = os.path.join(d, k)
        if not os.path.isdir(bdir):
            continue
        rj = _load(os.path.join(bdir, "repro.json"), {}) or {}
        try:
            mt = os.path.getmtime(bdir)
        except OSError:
            mt = 0.0
        bl = rj.get("build_label") or rj.get("build") or ""
        var = rj.get("variant") or ""
        cb = rj.get("cross_build_status") or ""
        bh = hbb.get(k) or rj.get("hits_by_build") or {}
        if isinstance(bh, dict) and bh:
            seen_builds = ",".join(sorted(bh))
        else:
            seen_builds = bl
        rows.append((
            mt, k, rj.get("kind") or "?", bl, var, cb,
            bool(rj.get("confirmed")), hits.get(k, rj.get("hits", "")),
            seen_builds, (rj.get("stack_sig") or rj.get("summary") or "")[:90],
        ))
    return sorted(rows, reverse=True)


def _disk_virgin_maps(out_dir):
    """Read virgin-*.json / virgin.json metadata present in `out_dir`."""
    maps = {}
    if not os.path.isdir(out_dir):
        return maps
    for fn in sorted(os.listdir(out_dir)):
        if fn == "virgin.json" or (fn.startswith("virgin-") and fn.endswith(".json")):
            meta = _load(os.path.join(out_dir, fn))
            if isinstance(meta, dict):
                name = meta.get("name") or ("default" if fn == "virgin.json" else fn[len("virgin-"):-5])
                maps[name] = meta
    return maps


def _collect_map_rows(out_dir, st):
    """Combine map_details, edges_by_build, by_build[*].maps, and on-disk
    virgin*.json into ordered rows for the Coverage maps section."""
    disk = _disk_virgin_maps(out_dir)
    details = st.get("map_details") if isinstance(st.get("map_details"), dict) else {}
    ebb = st.get("edges_by_build") if isinstance(st.get("edges_by_build"), dict) else {}
    vlb = st.get("virgin_loaded_by_build") if isinstance(st.get("virgin_loaded_by_build"), dict) else {}
    by_b = st.get("by_build") if isinstance(st.get("by_build"), dict) else {}

    slot_for = {}
    for sname, info in by_b.items():
        if isinstance(info, dict) and isinstance(info.get("maps"), dict):
            for mname in info["maps"]:
                slot_for[mname] = sname

    names = []
    for src in (details, ebb, disk):
        for k in src:
            if k not in names:
                names.append(k)
    if not names:
        return []
    # Single default map with no build-mix details adds nothing beyond the header row
    if names == ["default"] and not details and not ebb:
        return []

    rows = []
    for name in names:
        d = details.get(name) if isinstance(details.get(name), dict) else {}
        dm = disk.get(name) if isinstance(disk.get(name), dict) else {}
        role = d.get("role")
        if not role:
            if name.endswith("-ndebug"):
                role = "ndebug"
            elif name.endswith("-xwl"):
                role = "x11"
            else:
                role = "normal"
        slot = d.get("slot") or slot_for.get(name) or (
            name[:-len("-ndebug")] if name.endswith("-ndebug") else
            name[:-len("-xwl")] if name.endswith("-xwl") else name)
        build = d.get("build") or ""
        workers = d.get("workers")
        edges = d.get("edges")
        if edges is None:
            edges = ebb.get(name)
        if edges is None:
            edges = dm.get("edges", 0)
        resumed = d.get("virgin_loaded")
        if resumed is None and name in vlb:
            resumed = bool(vlb[name])
        fp = d.get("fingerprint") or dm.get("fingerprint") or ""
        rows.append((name, slot, build, role, workers, int(edges or 0), resumed, fp))
    return rows


def render_report(out_dir, title="wl-fuzzer report", limit=200):
    st = _load(os.path.join(out_dir, "stats.json"), {}) or {}
    el = int(st.get("elapsed_s") or 0)
    lines = [
        "# %s" % title, "",
        "_Generated %s (UTC)._" % _ts(time.time()), "",
        "| | |", "|---|---|",
        "| Elapsed | %dh%02dm%02ds |" % (el // 3600, (el % 3600) // 60, el % 60),
        "| Execs | %s (%s/s, %s/s/worker) |" % (
            st.get("execs"), st.get("execs_per_s"), st.get("execs_per_s_per_worker")),
        "| Workers | %s (variants: %s, Xwayland: %s, ndebug: %s%s, died: %s) |" % (
            st.get("workers"), st.get("config_variant_workers"),
            st.get("x11_workers"), st.get("ndebug_workers"),
            (", ipcsub: %s" % st.get("ipcsub_workers"))
            if st.get("ipcsub_workers") is not None else "",
            st.get("workers_died")),
        "| Edges / corpus | %s / %s |" % (st.get("edges"), st.get("corpus")),
        "| Crashes / hangs / state / UBSan | %s / %s / %s / %s |" % (
            st.get("crashes"), st.get("hangs"), st.get("state"), st.get("ubsan_sites")),
    ]
    nd_rate = st.get("ndebug_corpus_rate")
    if isinstance(nd_rate, dict):
        lines.append(
            "| NDEBUG corpus | %s kept, %s capped (%.1f/hr, %.1f/w/hr vs normal %.1f/hr, %.1f/w/hr; cap %sx) |" % (
                st.get("ndebug_corpus_kept", 0), st.get("ndebug_corpus_capped", 0),
                float(nd_rate.get("ndebug_per_hr") or 0),
                float(nd_rate.get("ndebug_per_worker_hr") or 0),
                float(nd_rate.get("normal_per_hr") or 0),
                float(nd_rate.get("normal_per_worker_hr") or 0),
                nd_rate.get("cap_ratio", 0),
            ))
    if "cross_replays" in st:
        lines.append("| Cross-build replays | %s (same: %s, diff: %s) |" % (
            st.get("cross_replays", 0), st.get("cross_repro_same", 0), st.get("cross_repro_diff", 0)))
    lines.append("")

    by_b = st.get("by_build")
    if isinstance(by_b, dict) and by_b:
        lines += [
            "## Builds", "",
            "| build | variant | workers | execs | execs/s/w | edges | reboots | known-crash reboots | known-crash time % |",
            "|---|---|---:|---:|---:|---:|---:|---:|---:|",
        ]
        for name, info in by_b.items():
            lines.append("| `%s` | `%s` | %d | %d | %.2f | %d | %d (%.1fs) | %d (%.1fs) | %.2f%% |" % (
                name, info.get("build") or "", info.get("workers", 0),
                info.get("execs", 0), float(info.get("execs_per_s_per_worker") or 0),
                info.get("edges", 0), info.get("reboots", 0), float(info.get("reboot_s") or 0),
                info.get("known_crash_reboots", 0), float(info.get("known_crash_reboot_s") or 0),
                float(info.get("known_crash_time_pct") or 0)))
        lines.append("")

    map_rows = _collect_map_rows(out_dir, st)
    if map_rows:
        lines += [
            "## Coverage maps", "",
            "| map | slot | build | role | workers | edges | resumed | fingerprint |",
            "|---|---|---|---|---:|---:|---|---|",
        ]
        for mname, slot, build, role, workers, edges, resumed, fp in map_rows:
            wcell = str(workers) if workers is not None else "-"
            rcell = "-" if resumed is None else ("yes" if resumed else "no")
            bcell = ("`%s`" % build) if build else "-"
            fcell = ("`%s`" % fp[:16]) if fp else "-"
            lines.append("| `%s` | `%s` | %s | %s | %s | %d | %s | %s |" % (
                mname, slot, bcell, role, wcell, edges, rcell, fcell))
        lines.append("")

    for sub in ("crashes", "hangs", "state"):
        rows = _bucket_rows(out_dir, sub)
        lines += [
            "## %s (%d)" % (sub, len(rows)), "",
            "| first seen | bucket | kind | build | cross-build | confirmed | hits | stack_sig / summary |",
            "|---|---|---|---|---|---|---:|---|",
        ]
        for mt, k, kind, bl, var, cb, conf, hits, _sb, sig in rows[:limit]:
            bcell = ("`%s` %s" % (bl, var)).strip() if bl else var
            cbcell = ("`%s`" % cb) if cb else "-"
            lines.append("| %s | `%s` | %s | %s | %s | %s | %s | `%s` |" % (
                _ts(mt), k, kind, bcell, cbcell, "yes" if conf else "no", hits, sig))
        lines.append("")

    udir = os.path.join(out_dir, "ubsan")
    if os.path.isdir(udir):
        sites = sorted(x for x in os.listdir(udir) if os.path.isdir(os.path.join(udir, x)))
        by_b_cnt = {}
        diff_cnt = 0
        for s in sites:
            sj = _load(os.path.join(udir, s, "site.json"), {}) or {}
            bl = sj.get("build_label") or sj.get("build") or "?"
            by_b_cnt[bl] = by_b_cnt.get(bl, 0) + 1
            cbs = sj.get("cross_build_status") or ""
            if cbs.startswith("only:"):
                diff_cnt += 1
        lines.append("## UBSan sites: %d (by first-seen build: %s%s)" % (
            len(sites),
            ", ".join("%s=%d" % (b, n) for b, n in sorted(by_b_cnt.items())) or "none",
            ("; single-build only: %d" % diff_cnt) if diff_cnt else "",
        ))
        lines.append("")

    return "\n".join(lines) + "\n"

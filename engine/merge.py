"""Merge multiple wl-fuzzer campaign directories into one campaign state.

Preserves:
  - Corpora (seeds-cmin, corpus-hist, out/corpus), deduplicated by content hash
  - Shared state-feedback bitmap (out/states.bin) via bitwise OR
  - Per-build edge virgin maps (out/virgin*.bin+json): ports directly via
    bitwise AND only when the source binary + coverage shim match the target
    build's fingerprint; never mixes edge positions across different binaries.
    With --replay-edges (or --cmin), replays unmatched sources' corpora on the
    target build(s) to re-derive their edges safely.
  - Finding buckets (out/{crashes,hangs,state,ubsan}), preferring confirmed and
    minimized copies on bucket collisions, plus known-extra dirs
  - Finding history counters (hits.json, hits_by_build.json, ubsan_hits.json,
    client_timeouts.json)
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
if HERE not in sys.path:
    sys.path.insert(0, HERE)
if REPO not in sys.path:
    sys.path.append(REPO)

import buildmix
from cov import MAP_SIZE
from reqstats import atomic_json

STATE_BYTES = (1 << 23) // 8   # matches fuzz.STATE_BITS // 8 (1 MiB)


def _load_json(path, default=None):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def _virgin_stats(raw):
    edges = MAP_SIZE - raw.count(0xff)
    bits = sum((0xff ^ b).bit_count() for b in raw)
    return edges, bits


def _state_bits(raw):
    return int.from_bytes(raw, "little").bit_count()


def _source_layout(src_dir):
    """Accept either a campaign root (containing out/) or an out/ dir directly."""
    src_dir = os.path.abspath(src_dir)
    out_dir = os.path.join(src_dir, "out")
    if os.path.isdir(out_dir):
        root = src_dir
    else:
        root = os.path.dirname(src_dir)
        out_dir = src_dir
    corpus_dirs = []
    for rel in ("seeds-cmin", "corpus-hist"):
        p = os.path.join(root, rel)
        if os.path.isdir(p):
            corpus_dirs.append(p)
    oc = os.path.join(out_dir, "corpus")
    if os.path.isdir(oc):
        corpus_dirs.append(oc)
    known_extra = os.path.join(root, "known-extra")
    return {
        "name": os.path.basename(root) or root,
        "root": root,
        "out": out_dir,
        "corpus_dirs": corpus_dirs,
        "known_extra": known_extra if os.path.isdir(known_extra) else None,
    }


def _collect_wlfz(dirs):
    """Return list of (path, sha1_digest, size) for all *.wlfz under dirs."""
    found = []
    skip = {"findings", "crashes", "hangs", "state", "ubsan", "orig", "triage_tmp"}
    for top in dirs:
        if not os.path.isdir(top):
            continue
        for root, subdirs, files in os.walk(top):
            subdirs[:] = sorted(d for d in subdirs if d not in skip
                                and not d.startswith(".") and not d.startswith("worker"))
            for fn in sorted(files):
                if not fn.endswith(".wlfz") or fn.startswith("."):
                    continue
                p = os.path.join(root, fn)
                try:
                    data = open(p, "rb").read()
                except OSError:
                    continue
                found.append((p, hashlib.sha1(data).digest(), len(data)))
    return found


def _find_virgin_files(out_dir):
    """Return list of (bin_path, meta_path, meta_dict) in out_dir."""
    out = []
    if not os.path.isdir(out_dir):
        return out
    for fn in sorted(os.listdir(out_dir)):
        if fn == "virgin.json" or (fn.startswith("virgin-") and fn.endswith(".json")):
            mp = os.path.join(out_dir, fn)
            bp = os.path.join(out_dir, fn[:-5] + ".bin")
            if not os.path.exists(bp):
                continue
            meta = _load_json(mp)
            if isinstance(meta, dict) and meta.get("map_size") == MAP_SIZE:
                out.append((bp, mp, meta))
    return out


def _shim_src_matches(src_root):
    """True if src_root/wlfz/coverage/cov_shim.c exists and matches our REPO's."""
    ours = os.path.join(REPO, "coverage", "cov_shim.c")
    theirs = os.path.join(src_root, "wlfz", "coverage", "cov_shim.c")
    try:
        return open(ours, "rb").read() == open(theirs, "rb").read()
    except OSError:
        return False


def _virgin_matches_target(meta, src_root, target_fp, target_install_fp):
    """Verify whether a source virgin map's metadata matches a target build.

    Returns (matched: bool, reason: str). Never matches across different
    compositor binaries or incompatible coverage shims."""
    sfp = meta.get("fingerprint")
    if not sfp or not target_fp:
        return False, "missing_fingerprint"
    if sfp == target_fp:
        return True, "exact_fingerprint"
    if target_install_fp:
        # Match if source recorded the same install_fingerprint and same shim source
        if meta.get("install_fingerprint") == target_install_fp and _shim_src_matches(src_root):
            return True, "install_fingerprint+shim_src"
        # Or if source's own wlfz checkout has libcov_shim.so compiled from the
        # exact same cov_shim.c (different ELF build-id between worktrees)
        src_shim = os.path.join(src_root, "wlfz", "coverage", "build", "libcov_shim.so")
        if os.path.exists(src_shim) and _shim_src_matches(src_root):
            try:
                h = hashlib.sha256()
                h.update(("map:%d\0" % MAP_SIZE).encode())
                h.update(open(src_shim, "rb").read())
                h.update(target_install_fp.encode())
                if h.hexdigest()[:24] == sfp:
                    return True, "source_shim_match+install_fingerprint"
            except OSError:
                pass
    return False, "fingerprint_mismatch(%s!=%s)" % (sfp, target_fp)


def _bucket_rank(bdir):
    """Preference key for deduplicating a finding bucket present in >1 source:
    confirmed > minimized > has cross_build > hits > newer mtime."""
    rj = _load_json(os.path.join(bdir, "repro.json"), {}) or {}
    try:
        mt = os.path.getmtime(bdir)
    except OSError:
        mt = 0.0
    return (
        1 if rj.get("confirmed") is True else 0,
        1 if rj.get("minimized") is True else 0,
        1 if rj.get("cross_build") else 0,
        int(rj.get("hits") or 0),
        mt,
    )


def _site_rank(sdir):
    sj = _load_json(os.path.join(sdir, "site.json"), {}) or {}
    try:
        mt = os.path.getmtime(sdir)
    except OSError:
        mt = 0.0
    return (1 if sj.get("cross_build") else 0, int(sj.get("hits") or 0), mt)


def _copy_tree(src, dst):
    if os.path.exists(dst):
        shutil.rmtree(dst)
    shutil.copytree(src, dst, symlinks=True)


def _merge_findings(sources, dst_out, extra_known_dirs=()):
    """Merge crashes/, hangs/, state/, ubsan/, known-extra/, and hit counters."""
    before = {}
    after = {}

    # 1. Merge counter JSON files
    merged_hits = {}
    merged_hbb = {}        # bucket -> {build: {kind: count}}
    merged_uh = {}         # site -> {"hits": n, "status": ..., "hits_by_build": {...}}
    merged_ct = {}         # timeout_sig -> count

    for src in sources:
        sname = src["name"]
        od = src["out"]
        binfo = {}

        hj = _load_json(os.path.join(od, "hits.json"), {}) or {}
        binfo["hits_buckets"] = len(hj)
        binfo["hits_total"] = sum(v for v in hj.values() if isinstance(v, int))
        for k, v in hj.items():
            if isinstance(v, int) and v > 0:
                merged_hits[k] = merged_hits.get(k, 0) + v

        hbb = _load_json(os.path.join(od, "hits_by_build.json"), {}) or {}
        binfo["hits_by_build_buckets"] = len(hbb)
        for key, builds in hbb.items():
            if not isinstance(builds, dict):
                continue
            for b, kinds in builds.items():
                if not isinstance(kinds, dict):
                    continue
                for kind, n in kinds.items():
                    if isinstance(n, int) and n > 0:
                        d = merged_hbb.setdefault(key, {}).setdefault(b, {})
                        d[kind] = d.get(kind, 0) + n

        uh = _load_json(os.path.join(od, "ubsan_hits.json"), {}) or {}
        binfo["ubsan_hits_sites"] = len(uh)
        for k, ent in uh.items():
            if not isinstance(ent, dict):
                continue
            cur = merged_uh.setdefault(k, {"hits": 0, "status": "new"})
            cur["hits"] += int(ent.get("hits") or 0)
            if ent.get("status") == "known":
                cur["status"] = "known"
            eb = ent.get("hits_by_build")
            if isinstance(eb, dict):
                cb = cur.setdefault("hits_by_build", {})
                for b, n in eb.items():
                    if isinstance(n, int) and n > 0:
                        cb[b] = cb.get(b, 0) + n

        ct = _load_json(os.path.join(od, "client_timeouts.json"), {}) or {}
        for k, v in ct.items():
            if isinstance(v, int) and v > 0:
                merged_ct[k] = merged_ct.get(k, 0) + v

        before[sname] = binfo

    # 2. Merge bucket dirs: crashes, hangs, state
    for sub in ("crashes", "hangs", "state"):
        dst_sub = os.path.join(dst_out, sub)
        os.makedirs(dst_sub, exist_ok=True)
        chosen = {}  # bucket_name -> (rank, src_bdir)
        for src in sources:
            sd = os.path.join(src["out"], sub)
            cnt = conf = 0
            if os.path.isdir(sd):
                for name in sorted(os.listdir(sd)):
                    bdir = os.path.join(sd, name)
                    if not os.path.isdir(bdir):
                        continue
                    cnt += 1
                    rk = _bucket_rank(bdir)
                    if rk[0]:
                        conf += 1
                    if name not in chosen or rk > chosen[name][0]:
                        chosen[name] = (rk, bdir)
            before[src["name"]][sub] = {"total": cnt, "confirmed": conf}

        after_conf = 0
        for name, (rk, src_bdir) in sorted(chosen.items()):
            dst_bdir = os.path.join(dst_sub, name)
            _copy_tree(src_bdir, dst_bdir)
            if rk[0]:
                after_conf += 1
            rj = os.path.join(dst_bdir, "repro.json")
            if os.path.exists(rj):
                r = _load_json(rj)
                if isinstance(r, dict):
                    if name in merged_hits:
                        r["hits"] = merged_hits[name]
                    if name in merged_hbb:
                        r["hits_by_build"] = merged_hbb[name]
                    atomic_json(rj, r, indent=2)
        after[sub] = {"total": len(chosen), "confirmed": after_conf}

    # 3. Merge ubsan/ site dirs
    dst_ub = os.path.join(dst_out, "ubsan")
    os.makedirs(dst_ub, exist_ok=True)
    chosen_ub = {}
    for src in sources:
        sd = os.path.join(src["out"], "ubsan")
        cnt = 0
        if os.path.isdir(sd):
            for name in sorted(os.listdir(sd)):
                sdir = os.path.join(sd, name)
                if not os.path.isdir(sdir):
                    continue
                cnt += 1
                rk = _site_rank(sdir)
                if name not in chosen_ub or rk > chosen_ub[name][0]:
                    chosen_ub[name] = (rk, sdir)
        before[src["name"]]["ubsan"] = cnt

    for name, (_, src_sdir) in sorted(chosen_ub.items()):
        dst_sdir = os.path.join(dst_ub, name)
        _copy_tree(src_sdir, dst_sdir)
        sj = os.path.join(dst_sdir, "site.json")
        if os.path.exists(sj) and name in merged_uh:
            j = _load_json(sj)
            if isinstance(j, dict):
                j["hits"] = merged_uh[name]["hits"]
                if "hits_by_build" in merged_uh[name]:
                    j["hits_by_build"] = merged_uh[name]["hits_by_build"]
                atomic_json(sj, j, indent=2)
    after["ubsan"] = len(chosen_ub)

    # 4. Write merged counter JSONs
    atomic_json(os.path.join(dst_out, "hits.json"), dict(sorted(merged_hits.items())))
    atomic_json(os.path.join(dst_out, "hits_by_build.json"), dict(sorted(merged_hbb.items())))
    atomic_json(os.path.join(dst_out, "ubsan_hits.json"), dict(sorted(merged_uh.items())))
    if merged_ct:
        atomic_json(os.path.join(dst_out, "client_timeouts.json"),
                    dict(sorted(merged_ct.items(), key=lambda kv: (-kv[1], kv[0]))))

    after["hits_buckets"] = len(merged_hits)
    after["hits_total"] = sum(merged_hits.values())
    after["hits_by_build_buckets"] = len(merged_hbb)
    after["ubsan_hits_sites"] = len(merged_uh)

    # 5. Merge known-extra directories (from sources and explicit --known-dir)
    known_srcs = [s["known_extra"] for s in sources if s["known_extra"]]
    known_srcs += [os.path.abspath(d) for d in extra_known_dirs if os.path.isdir(d)]
    known_chosen = {}
    for kd in known_srcs:
        for name in sorted(os.listdir(kd)):
            bdir = os.path.join(kd, name)
            if not os.path.isdir(bdir):
                continue
            rk = _bucket_rank(bdir)
            if name not in known_chosen or rk > known_chosen[name][0]:
                known_chosen[name] = (rk, bdir)
    if known_chosen:
        dst_known = os.path.join(os.path.dirname(dst_out), "known-extra")
        os.makedirs(dst_known, exist_ok=True)
        for name, (_, src_bdir) in sorted(known_chosen.items()):
            _copy_tree(src_bdir, os.path.join(dst_known, name))
    after["known_extra"] = len(known_chosen)

    return before, after


def merge_campaigns(src_dirs, dst_dir, target_builds=None, extra_known_dirs=(),
                    replay_edges=False, run_cmin=False, edges_only=False,
                    workers=4, restart_n=100, ubsan_halt=False, mock=False,
                    link_corpus=False, force=False, eval_build_fn=None,
                    fingerprint_fn=None):
    """Merge `src_dirs` into a new campaign directory `dst_dir`.

    `target_builds`: list of dicts {"name": map_name_or_None, "build": str,
    "spec": TargetSpec, "fp": str|None, "install_fp": str|None}.
    """
    t0 = time.time()
    dst_dir = os.path.abspath(dst_dir)
    if os.path.exists(dst_dir) and os.listdir(dst_dir):
        if not force:
            raise ValueError("--out %s is not empty (use --force to overwrite)" % dst_dir)
        shutil.rmtree(dst_dir)
    dst_out = os.path.join(dst_dir, "out")
    dst_seeds = os.path.join(dst_dir, "seeds-cmin")
    os.makedirs(os.path.join(dst_out, "corpus"), exist_ok=True)
    os.makedirs(dst_seeds, exist_ok=True)

    sources = [_source_layout(d) for d in src_dirs]
    report = {
        "sources": [{"name": s["name"], "root": s["root"], "out": s["out"]} for s in sources],
        "out": dst_dir,
        "before": {},
        "after": {},
    }

    # 1. Corpus merge (deduplicated by content SHA-1)
    seen_sha = {}          # sha1 -> (src_path, size, src_names_set)
    per_src_files = {}     # src_name -> [(path, sha1, size)]
    corpus_before = {}
    for src in sources:
        items = _collect_wlfz(src["corpus_dirs"])
        src_shas = set()
        for p, sha, sz in items:
            src_shas.add(sha)
            if sha not in seen_sha:
                seen_sha[sha] = [p, sz, {src["name"]}]
            else:
                seen_sha[sha][2].add(src["name"])
        per_src_files[src["name"]] = items
        corpus_before[src["name"]] = {
            "files_raw": len(items),
            "unique": len(src_shas),
            "dirs": src["corpus_dirs"],
        }

    # Write deduplicated corpus to seeds-cmin/
    used_names = set()
    merged_inputs = []     # [(dst_path, size, sha1, src_names_set)]
    for sha, (src_p, sz, snames) in sorted(seen_sha.items(), key=lambda kv: kv[1][0]):
        fn = os.path.basename(src_p)
        if fn in used_names:
            fn = sha.hex()[:8] + "_" + fn
        used_names.add(fn)
        dst_p = os.path.join(dst_seeds, fn)
        if link_corpus:
            try:
                os.link(src_p, dst_p)
            except OSError:
                shutil.copyfile(src_p, dst_p)
        else:
            shutil.copyfile(src_p, dst_p)
        merged_inputs.append((dst_p, sz, sha, snames))

    report["before"]["corpus"] = corpus_before
    report["after"]["corpus"] = {
        "unique": len(merged_inputs),
        "raw_total": sum(v["files_raw"] for v in corpus_before.values()),
        "duplicates_dropped": sum(v["files_raw"] for v in corpus_before.values()) - len(merged_inputs),
        "dir": dst_seeds,
    }

    # 2. Merge states.bin (build-independent state hashes -> bitwise OR)
    states_before = {}
    merged_states_int = 0
    any_states = False
    for src in sources:
        sp = os.path.join(src["out"], "states.bin")
        if os.path.exists(sp):
            try:
                raw = open(sp, "rb").read()
            except OSError:
                raw = b""
            if len(raw) == STATE_BYTES:
                bits = _state_bits(raw)
                states_before[src["name"]] = bits
                merged_states_int |= int.from_bytes(raw, "little")
                any_states = True
            else:
                states_before[src["name"]] = 0
        else:
            states_before[src["name"]] = 0
    if any_states:
        sbytes = merged_states_int.to_bytes(STATE_BYTES, "little")
        with open(os.path.join(dst_out, "states.bin"), "wb") as f:
            f.write(sbytes)
        merged_state_bits = merged_states_int.bit_count()
    else:
        merged_state_bits = 0
    report["before"]["states_bits"] = states_before
    report["after"]["states_bits"] = merged_state_bits

    # 3. Merge findings & counters
    f_before, f_after = _merge_findings(sources, dst_out, extra_known_dirs=extra_known_dirs)
    report["before"]["findings"] = f_before
    report["after"]["findings"] = f_after

    # 4. Inspect source virgin maps & port matching ones per target build
    src_virgins = {}
    virgins_before = {}
    for src in sources:
        vlist = _find_virgin_files(src["out"])
        src_virgins[src["name"]] = vlist
        entries = []
        for bp, mp, meta in vlist:
            try:
                raw = open(bp, "rb").read()
            except OSError:
                continue
            if len(raw) != MAP_SIZE:
                continue
            e, bb = _virgin_stats(raw)
            entries.append({
                "file": os.path.basename(bp),
                "name": meta.get("name"),
                "fingerprint": meta.get("fingerprint"),
                "edges": e,
                "bucket_bits": bb,
            })
        virgins_before[src["name"]] = entries
    report["before"]["edges"] = virgins_before

    # Default target_builds if none passed: preserve each source's virgin map
    # under its source name (never mixing mismatched fingerprints)
    target_builds = list(target_builds or [])
    edges_after = {}
    cmin_feats = {}       # idx -> list of namespaced features (if run_cmin)
    cmin_per_build = {}

    if not target_builds:
        # Group source virgin maps by fingerprint so identical binaries merge
        by_fp = {}
        for src in sources:
            for bp, mp, meta in src_virgins[src["name"]]:
                raw = open(bp, "rb").read()
                if len(raw) != MAP_SIZE:
                    continue
                fp = meta.get("fingerprint") or src["name"]
                g = by_fp.setdefault(fp, {"name": meta.get("name") or src["name"],
                                          "fp": fp, "install_fp": meta.get("install_fingerprint"),
                                          "vint": int.from_bytes(b"\xff" * MAP_SIZE, "little"),
                                          "sources": []})
                g["vint"] &= int.from_bytes(raw, "little")
                g["sources"].append(src["name"])
        used_map_names = set()
        for fp, g in by_fp.items():
            vbytes = g["vint"].to_bytes(MAP_SIZE, "little")
            mname = None if len(by_fp) == 1 else g["name"]
            if mname is not None:
                if mname in used_map_names:
                    mname = "%s_%s" % (mname, buildmix.safe_map_name(fp)[:8])
                used_map_names.add(mname)
            vp, mp = buildmix.virgin_paths(dst_out, mname)
            with open(vp, "wb") as f:
                f.write(vbytes)
            e, bb = _virgin_stats(vbytes)
            m = {"fingerprint": g["fp"], "map_size": MAP_SIZE, "edges": e, "ts": time.time()}
            if mname:
                m["name"] = mname
            if g.get("install_fp"):
                m["install_fingerprint"] = g["install_fp"]
            atomic_json(mp, m, indent=2)
            edges_after[mname or "default"] = {
                "fingerprint": g["fp"], "ported_from": g["sources"],
                "replayed_sources": [], "edges": e, "bucket_bits": bb,
            }
    else:
        for ti, tb in enumerate(target_builds):
            tname = tb["name"]
            tspec = tb["spec"]
            tfp = tb.get("fp") or (fingerprint_fn(tspec, mock=mock) if fingerprint_fn else None)
            tifp = tb.get("install_fp") or buildmix.install_fp_for(tspec, mock=mock)
            is_opt = bool(tb.get("optional"))
            vint = int.from_bytes(b"\xff" * MAP_SIZE, "little")
            ported_from = []
            ported_details = {}
            unmatched_sources = []
            named_in_sources = False

            for src in sources:
                matched_any = False
                for bp, mp, meta in src_virgins[src["name"]]:
                    if tname and meta.get("name") == tname:
                        named_in_sources = True
                    ok, reason = _virgin_matches_target(meta, src["root"], tfp, tifp)
                    if ok:
                        raw = open(bp, "rb").read()
                        if len(raw) == MAP_SIZE:
                            vint &= int.from_bytes(raw, "little")
                            matched_any = True
                            ported_from.append(src["name"])
                            ported_details[src["name"]] = reason
                if not matched_any:
                    unmatched_sources.append(src["name"])

            # Optional companion builds (e.g. <slot>-ndebug, separate <slot>-xwl)
            # are ported whenever present in sources, and replayed/cmin'd only if
            # sources already have maps for them (or caller explicitly opted in).
            if is_opt and not ported_from and not named_in_sources:
                continue

            v_ported = vint.to_bytes(MAP_SIZE, "little")
            ported_edges, ported_bits = _virgin_stats(v_ported)

            replayed_sources = []
            replayed_count = 0
            replay_skipped = {}
            if (run_cmin or (replay_edges and unmatched_sources)) and eval_build_fn is not None:
                if run_cmin:
                    # cmin needs coverage of every merged input on this build
                    to_eval_idx = list(range(len(merged_inputs)))
                    replayed_sources = [s["name"] for s in sources]
                else:
                    # only replay inputs that came from unmatched sources (and
                    # aren't already in a ported source's corpus)
                    unmatched_set = set(unmatched_sources)
                    ported_set = set(ported_from)
                    to_eval_idx = [
                        i for i, (_, _, _, snames) in enumerate(merged_inputs)
                        if (snames & unmatched_set) and not (snames & ported_set)
                    ]
                    replayed_sources = list(unmatched_sources)

                if to_eval_idx:
                    eval_inputs = [(merged_inputs[i][0], merged_inputs[i][1]) for i in to_eval_idx]
                    bf, vb, bskip, _ = eval_build_fn(
                        eval_inputs, tb["build"], tspec, workers, mock,
                        ubsan_halt, restart_n, edges_only=edges_only, label=tname or tb["build"])
                    vint &= int.from_bytes(vb, "little")
                    replayed_count = len(eval_inputs)
                    replay_skipped = bskip
                    if run_cmin:
                        shift = ti << 24
                        for local_i, arr in bf.items():
                            orig_i = to_eval_idx[local_i]
                            cmin_feats.setdefault(orig_i, []).extend(shift | f for f in arr)
                        cmin_per_build[tname or tb["build"]] = {
                            "usable": len(bf), "skipped": bskip,
                            "replay_edges": MAP_SIZE - vb.count(0xff),
                        }

            vbytes = vint.to_bytes(MAP_SIZE, "little")
            e, bb = _virgin_stats(vbytes)
            has_any_edges = (e > 0)
            if has_any_edges and tfp:
                vp, mp = buildmix.virgin_paths(dst_out, tname)
                with open(vp, "wb") as f:
                    f.write(vbytes)
                m = {"fingerprint": tfp, "map_size": MAP_SIZE, "edges": e, "ts": time.time()}
                if tname:
                    m["name"] = tname
                if tifp:
                    m["install_fingerprint"] = tifp
                atomic_json(mp, m, indent=2)
            entry = {
                "build": tb["build"],
                "fingerprint": tfp,
                "ported_from": ported_from,
                "ported_reasons": ported_details,
                "ported_edges": ported_edges,
                "ported_bucket_bits": ported_bits,
                "unmatched_sources": unmatched_sources,
                "replayed_sources": replayed_sources,
                "replayed_inputs": replayed_count,
                "replay_skipped": replay_skipped,
                "edges": e,
                "bucket_bits": bb,
                "virgin_written": bool(has_any_edges and tfp),
                "needs_prime": not bool(has_any_edges and tfp),
            }
            if tb.get("role"):
                entry["role"] = tb["role"]
            edges_after[tname or tb["build"]] = entry

        # If --cmin was requested, replace seeds-cmin with the minimized set
        if run_cmin and cmin_feats:
            order = sorted(cmin_feats, key=lambda i: (merged_inputs[i][1], merged_inputs[i][0]))
            best, count = {}, {}
            for i in order:
                for f in cmin_feats[i]:
                    if f not in best:
                        best[f] = i
                    count[f] = count.get(f, 0) + 1
            covered = set()
            kept_set = set()
            for f in sorted(best, key=lambda f: (count[f], f)):
                if f in covered:
                    continue
                i = best[f]
                kept_set.add(i)
                covered.update(cmin_feats[i])
            for i, (dst_p, _, _, _) in enumerate(merged_inputs):
                if i not in kept_set and os.path.exists(dst_p):
                    os.remove(dst_p)
            report["after"]["corpus"]["cmin_kept"] = len(kept_set)
            report["after"]["corpus"]["cmin_by_build"] = cmin_per_build

    report["after"]["edges"] = edges_after
    report["elapsed_s"] = round(time.time() - t0, 2)
    atomic_json(os.path.join(dst_dir, "merge-report.json"), report, indent=2)
    return report

"""Per-request execution statistics ("did we ever actually send X?").

For every executed program the client's JSON Lines result tells which op
indices were skipped (and why) and how many ops ran. `ReqStats.account()`
maps op indices back to the program's ops, resolves each op's host object
to its interface (bind / typed new_id / untyped new_id / server-created
`IFACE_K` names), and counts:

  requests["iface.request"] = {"executed", "skipped", "raw_executed", "raw_skipped"}
  binds["iface"]            = {"executed", "skipped"}
  skip_reasons["<kind>/skip:<why>"] = n

An op counts as executed when the client did not skip it and it lies within
the first `ops_executed` non-skipped ops (ops after a client break — timeout,
connect failure — are neither). Skip indices >= ops_total (the client's
implicit final sync) are ignored.
"""
from __future__ import annotations

import json
import os
import re

# IFACE_K, or the per-client alias cN_IFACE_K
_SERVER_NAME_RE = re.compile(r"^(?:c[0-3]_)?(?P<iface>[A-Za-z_][A-Za-z0-9_]*?)_(?P<k>\d+)$")
_DISPLAY_NAME_RE = re.compile(r"^c[0-3]_display$")
_REGISTRY_NAME_RE = re.compile(r"^c[0-3]_registry$")
_SAFE_LABEL_RE = re.compile(r"[^A-Za-z0-9._+-]+")


def op_keys(prog, model):
    """[(op_kind, key)] per op of prog, in client op-index order.
    key: "iface.request" for req/rawreq, "iface" for bind/bind!, else None."""
    ifaces = {}                       # program name -> interface
    out = []

    def host_iface(name):
        it = ifaces.get(name)
        if it:
            return it
        if _DISPLAY_NAME_RE.match(name):
            return "wl_display"
        if _REGISTRY_NAME_RE.match(name):
            return "wl_registry"
        m = _SERVER_NAME_RE.match(name)
        if m and model.iface(m.group("iface")):
            return m.group("iface")
        return None

    for _, line in prog.ops():
        k, f = line.kind, line.fields
        key = None
        try:
            if k == "connect" and f:
                ifaces[f[0] + "_display"] = "wl_display"
                ifaces[f[0] + "_registry"] = "wl_registry"
            elif k in ("bind", "bind!") and len(f) >= 3:
                iface = f[2].split("@", 1)[0]
                ifaces[f[1]] = iface
                key = iface
            elif k == "name" and len(f) == 2 and (f[1].startswith("o:$ev:") or f[1].startswith("o:$ev!:")):
                ref = f[1].split(":", 2)[2]
                obj, ev, idx = ref.rsplit(".", 2)
                hi = host_iface(obj)
                it = model.iface(hi) if hi else None
                evd = next((e for e in it.events if e["name"] == ev), None) if it else None
                ai = int(idx)
                if evd and 0 <= ai < len(evd["args"]):
                    ti = evd["args"][ai].get("interface")
                    if ti:
                        ifaces[f[0]] = ti
            elif k == "req" and f:
                obj, _, rq = f[0].partition(".")
                hi = host_iface(obj)
                it = model.iface(hi) if hi else None
                spec = it.req_by_name.get(rq) if it else None
                # a request the host's interface doesn't have is no_request
                # for the client: never count it as IFACE.REQUEST
                key = "%s.%s" % (hi if spec else "?", rq)
                for t in f[1:]:
                    if t.startswith("new:"):
                        parts = t.split(":")
                        if len(parts) >= 3:
                            ifaces[parts[1]] = parts[2]
                        elif spec:
                            for a in spec["args"]:
                                if a["type"] == "new_id" and a.get("interface"):
                                    ifaces[parts[1]] = a["interface"]
                                    break
            elif k == "rawreq" and len(f) >= 2:
                hi = None if "#" in f[0] else host_iface(f[0])
                rq = "#" + f[1]
                it = model.iface(hi) if hi else None
                spec = None
                if it:
                    try:
                        opc = int(f[1], 0)
                        for r in it.requests:
                            if r["opcode"] == opc:
                                rq = r["name"]
                                spec = r
                                break
                    except ValueError:
                        pass
                key = "%s.%s" % (hi or "?", rq)
                for j, t in enumerate(f[2:]):
                    if t.startswith("new:"):
                        parts = t.split(":")
                        if len(parts) >= 3:
                            ifaces[parts[1]] = parts[2]
                        elif spec and j < len(spec["args"]) and \
                                spec["args"][j]["type"] == "new_id" and \
                                spec["args"][j].get("interface"):
                            ifaces[parts[1]] = spec["args"][j]["interface"]
        except Exception:
            key = None
        out.append((k, key))
    return out


class ReqStats:
    def __init__(self, build_label=None, renderer=None, run_id=None):
        self.build_label = build_label
        self.renderer = renderer
        self.run_id = run_id
        self.requests = {}
        self.binds = {}
        self.skip_reasons = {}
        self.programs = 0
        self.ops_total = 0
        self.ops_executed = 0
        self.ops_skipped = 0
        self.dirty = False

    def account(self, prog, result, model):
        if not result:
            return
        keys = op_keys(prog, model)
        n = min(len(keys), int(result.get("ops_total", len(keys)) or 0))
        skipped = {}
        for ent in result.get("skipped") or []:
            try:
                idx, why = int(ent[0]), str(ent[1])
            except (TypeError, ValueError, IndexError):
                continue
            if 0 <= idx < n:
                skipped[idx] = why
        budget = int(result.get("ops_executed", 0) or 0)
        self.programs += 1
        self.ops_total += n
        self.ops_skipped += len(skipped)
        for i in range(n):
            kind, key = keys[i]
            why = skipped.get(i)
            if why is not None:
                rk = "%s/%s" % (kind, why)
                self.skip_reasons[rk] = self.skip_reasons.get(rk, 0) + 1
                ex = False
            elif budget > 0:
                budget -= 1
                ex = True
                self.ops_executed += 1
            else:
                continue                      # never reached (client break)
            if key is None:
                continue
            if kind in ("bind", "bind!"):
                d = self.binds.setdefault(key, {"executed": 0, "skipped": 0})
                d["executed" if ex else "skipped"] += 1
            elif kind in ("req", "rawreq"):
                d = self.requests.setdefault(key, {"executed": 0, "skipped": 0,
                                                   "raw_executed": 0, "raw_skipped": 0})
                pre = "raw_" if kind == "rawreq" else ""
                d[pre + ("executed" if ex else "skipped")] += 1
        self.dirty = True

    def to_dict(self):
        d = {"programs": self.programs, "ops_total": self.ops_total,
             "ops_executed": self.ops_executed, "ops_skipped": self.ops_skipped,
             "requests": self.requests, "binds": self.binds,
             "skip_reasons": self.skip_reasons}
        if self.build_label:
            d["build_label"] = self.build_label
        if self.renderer:
            d["renderer"] = self.renderer
        if self.run_id:
            d["run_id"] = self.run_id
        return d

    def write(self, path):
        atomic_json(path, self.to_dict())
        self.dirty = False


def merge(parts, model=None):
    """Merge worker dicts; with a model, list every interface.request and
    advertised global (zeros included) so never-reached ones are visible."""
    req, binds, reasons = {}, {}, {}
    tot = {"programs": 0, "ops_total": 0, "ops_executed": 0, "ops_skipped": 0}
    if model is not None:
        for iname, it in model.interfaces.items():
            for r in it.requests:
                req["%s.%s" % (iname, r["name"])] = {"executed": 0, "skipped": 0,
                                                     "raw_executed": 0, "raw_skipped": 0}
        for g in model.globals:
            binds[g] = {"executed": 0, "skipped": 0}
    for p in parts:
        for k in tot:
            tot[k] += p.get(k, 0)
        for k, d in p.get("requests", {}).items():
            t = req.setdefault(k, {"executed": 0, "skipped": 0,
                                   "raw_executed": 0, "raw_skipped": 0})
            for kk, v in d.items():
                t[kk] = t.get(kk, 0) + v
        for k, d in p.get("binds", {}).items():
            t = binds.setdefault(k, {"executed": 0, "skipped": 0})
            for kk, v in d.items():
                t[kk] = t.get(kk, 0) + v
        for k, v in p.get("skip_reasons", {}).items():
            reasons[k] = reasons.get(k, 0) + v
    # never executed: requests of the model on interfaces a client can
    # reach from the advertised globals (without a model, every key)
    known = reachable_requests(model) if model is not None else None
    never = sorted(k for k, d in req.items()
                   if not k.startswith("?.") and ".#" not in k
                   and (known is None or k in known)
                   and d["executed"] == 0 and d["raw_executed"] == 0)
    out = dict(tot)
    out["skip_ratio"] = round(tot["ops_skipped"] / tot["ops_total"], 4) if tot["ops_total"] else 0.0
    out["requests_known"] = (sum(len(it.requests) for it in model.interfaces.values())
                             if model is not None else
                             sum(1 for k in req if not k.startswith("?.")))
    out["requests_never_executed"] = len(never)
    out["skip_reasons"] = dict(sorted(reasons.items(), key=lambda kv: -kv[1]))
    out["binds"] = binds
    out["requests"] = dict(sorted(req.items()))
    out["never_executed"] = never
    return out


def reachable_requests(model):
    """{"iface.request"} on interfaces reachable from the model's globals,
    honouring `since` versions on advertised globals, requests and events
    (wl_display v1: every client has one)."""
    max_ver = {}
    todo = []
    for g, gv in model.globals.items():
        it = model.iface(g)
        if not it:
            continue
        try:
            v = int(gv)
        except (TypeError, ValueError):
            v = 1
        v = min(max(v, 1), it.version)
        if v > max_ver.get(g, 0):
            max_ver[g] = v
            todo.append(g)
    if model.iface("wl_display") and "wl_display" not in max_ver:
        max_ver["wl_display"] = 1
        todo.append("wl_display")
    while todo:
        n = todo.pop()
        v = max_ver[n]
        it = model.iface(n)
        for m in it.requests + it.events:
            if m.get("since", 1) > v:
                continue
            for a in m["args"]:
                t = a.get("interface")
                if a["type"] == "new_id" and t and model.iface(t):
                    nv = min(v, model.iface(t).version)
                    if nv > max_ver.get(t, 0):
                        max_ver[t] = nv
                        todo.append(t)
    return {"%s.%s" % (n, r["name"]) for n, v in max_ver.items()
            for r in model.iface(n).requests if r.get("since", 1) <= v}


def safe_label(label):
    """Filename-safe token for a build+renderer label."""
    s = _SAFE_LABEL_RE.sub("_", str(label or "default")).strip("._")
    return s or "default"


def load_prior(out_dir):
    """Load persisted per-build/renderer reqstats from `<out>/reqstats/*.json`.
    Returns `{build_label: dict}`."""
    rdir = os.path.join(out_dir, "reqstats")
    out = {}
    if not os.path.isdir(rdir):
        return out
    for fn in sorted(os.listdir(rdir)):
        if not fn.endswith(".json") or fn.startswith("."):
            continue
        try:
            with open(os.path.join(rdir, fn)) as f:
                d = json.load(f)
        except (OSError, ValueError):
            continue
        if not isinstance(d, dict):
            continue
        lbl = d.get("build_label") or fn[:-5]
        out[lbl] = d
    return out


def merge_by_build(parts, prior=None, model=None):
    """Merge current-run worker `parts` with `prior` (`{build_label: dict}`)
    keeping separate statistics per build and renderer.
    Returns `(combined, per_build, updated_labels)`:
      - `per_build`: `{label: merged_dict}` (prior-only labels preserved as-is
        so a phase switch does not overwrite their renderer-specific stats);
      - `updated_labels`: labels present in `parts`;
      - `combined`: overall merged dict across all labels plus `by_build`."""
    prior = dict(prior or {})
    grouped = {}
    renderers = {}
    for p in parts:
        if not isinstance(p, dict):
            continue
        lbl = p.get("build_label") or "default"
        grouped.setdefault(lbl, []).append(p)
        if p.get("renderer"):
            renderers[lbl] = p["renderer"]

    per_build = {}
    updated = set()
    for lbl in sorted(set(prior) | set(grouped)):
        if lbl in grouped:
            lparts = ([prior[lbl]] if lbl in prior else []) + grouped[lbl]
            md = merge(lparts, model=model)
            md["build_label"] = lbl
            r = renderers.get(lbl) or (prior[lbl].get("renderer") if lbl in prior else None)
            if r:
                md["renderer"] = r
            per_build[lbl] = md
            updated.add(lbl)
        else:
            per_build[lbl] = prior[lbl]

    combined = merge(list(per_build.values()), model=model)
    by_build = {}
    for lbl, d in sorted(per_build.items()):
        ent = {
            "programs": d.get("programs", 0),
            "ops_total": d.get("ops_total", 0),
            "ops_executed": d.get("ops_executed", 0),
            "ops_skipped": d.get("ops_skipped", 0),
            "skip_ratio": d.get("skip_ratio", 0.0),
            "requests_never_executed": d.get("requests_never_executed", 0),
            "skip_reasons": d.get("skip_reasons", {}),
            "file": "reqstats/%s.json" % safe_label(lbl),
        }
        if d.get("renderer"):
            ent["renderer"] = d["renderer"]
        by_build[lbl] = ent
    combined["by_build"] = by_build
    return combined, per_build, updated


def write_merged(out_dir, parts, prior=None, model=None):
    """Merge current worker `parts` with `prior` and atomically write
    `<out>/reqstats/<safe_label>.json` (for updated labels) and the combined
    `<out>/reqstats.json` (with `by_build`)."""
    combined, per_build, updated = merge_by_build(parts, prior=prior, model=model)
    if updated:
        rdir = os.path.join(out_dir, "reqstats")
        os.makedirs(rdir, exist_ok=True)
        for lbl in sorted(updated):
            atomic_json(os.path.join(rdir, safe_label(lbl) + ".json"), per_build[lbl])
    atomic_json(os.path.join(out_dir, "reqstats.json"), combined)
    return combined


def atomic_json(path, data, indent=1):
    tmp = "%s.tmp.%d" % (path, os.getpid())
    with open(tmp, "w") as f:
        json.dump(data, f, indent=indent)
    os.replace(tmp, path)

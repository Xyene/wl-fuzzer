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


def op_keys(prog, model):
    """[(op_kind, key)] per op of prog, in client op-index order.
    key: "iface.request" for req/rawreq, "iface" for bind/bind!, else None."""
    ifaces = {}                       # program name -> interface
    out = []

    def host_iface(name):
        it = ifaces.get(name)
        if it:
            return it
        m = _SERVER_NAME_RE.match(name)
        if m and model.iface(m.group("iface")):
            return m.group("iface")
        return None

    for _, line in prog.ops():
        k, f = line.kind, line.fields
        key = None
        try:
            if k in ("bind", "bind!") and len(f) >= 3:
                iface = f[2].split("@", 1)[0]
                ifaces[f[1]] = iface
                key = iface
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
    def __init__(self):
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
        return {"programs": self.programs, "ops_total": self.ops_total,
                "ops_executed": self.ops_executed, "ops_skipped": self.ops_skipped,
                "requests": self.requests, "binds": self.binds,
                "skip_reasons": self.skip_reasons}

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
    """{"iface.request"} on interfaces reachable from the model's globals:
    a global, or created by a new_id arg of a request or an event of a
    reachable interface (wl_display: every client has one)."""
    seen = set()
    todo = [g for g in list(model.globals) + ["wl_display"] if model.iface(g)]
    while todo:
        n = todo.pop()
        if n in seen:
            continue
        seen.add(n)
        it = model.iface(n)
        for m in it.requests + it.events:
            for a in m["args"]:
                t = a.get("interface")
                if a["type"] == "new_id" and t and t not in seen and model.iface(t):
                    todo.append(t)
    return {"%s.%s" % (n, r["name"]) for n in seen for r in model.iface(n).requests}


def atomic_json(path, data, indent=1):
    tmp = "%s.tmp.%d" % (path, os.getpid())
    with open(tmp, "w") as f:
        json.dump(data, f, indent=indent)
    os.replace(tmp, path)

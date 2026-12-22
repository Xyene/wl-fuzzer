#!/usr/bin/env python3
"""Coverage-guided Wayland protocol fuzzer -- engine CLI.

Subcommands:
    run       multi-worker coverage-guided campaign (with --state-feedback
              keep, also guided by the target's state features)
    triage    re-confirm + dedupe + minimize everything in out/<c>/crashes
    minimize  minimize a single crash dir (or state/ dir)
    cmin      corpus minimization (keep a set preserving edge-bucket coverage)

The compositor is chosen with --target/--build/--root/--compositor (see
harness/targetspec.py). Python 3, stdlib only.
"""
from __future__ import annotations

import argparse
import contextlib
import ctypes
import fcntl
import hashlib
import json
import math
import multiprocessing as mp
import os
import random
import re
import shlex
import shutil
import signal
import sys
import time
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
if HERE not in sys.path:
    sys.path.insert(0, HERE)
if REPO not in sys.path:
    sys.path.append(REPO)

import cov
from cov import classify, Virgin, MAP_SIZE
from ddmin import ddmin
from wlfz import Program, Line
from model import Model
from mutate import Mutator, Ctl
from x11gen import X11Gen
from bufgen import UploadFailGen
from txngen import TxnGen
from protogen import ProtoGen
import backend as backend_mod
import buildmix
import merge as merge_mod
import report as report_mod
from reqstats import (ReqStats, merge as rq_merge, load_prior as rq_load_prior,
                      write_merged as rq_write_merged, atomic_json)
import targets
from harness.targetspec import TargetSpec
from harness.instance import BootCrash
from harness.classify import hang_stack_sig
from harness.checkpoint import client_violations, client_enum_details, enum_surfaced

PROTOCOLS = os.path.join(REPO, "client", "build", "protocols.json")
REPRO_PY = os.path.join(REPO, "harness", "repro.py")
LAUNCH_PY = os.path.join(REPO, "harness", "launch.py")
SEEDS = os.path.join(REPO, "seeds")
MEM_WARN_BYTES = 1 * 1024 * 1024 * 1024
HARD_MAX_WORKERS = 16
PERIODIC_S = 30.0          # hits.json / reqstats.json / ubsan hit flush cadence
STATE_BITS = 1 << 23       # --state-feedback: seen-state bitmap size (1 MiB)
STATE_LOG_MAX = 5000       # new state features logged per worker (states.txt)
FLAKY_MISSES = 3           # re-runs a new edge bit (bit 0) may miss before it is retired
FLAKY_COUNT_MISSES = 1     # count-bucket bits (>= 2 hits) retire on first missed re-run
BOOT_CRASH_MAX = 5         # consecutive boot crashes before a worker gives up
VIRGIN_FILE = "virgin.bin"
VIRGIN_META = "virgin.json"
STATES_FILE = "states.bin"
CORPUS_SCAN_S = 5.0        # corpus dir rescans (other workers' finds), at most every
RECENT_SHARE = 0.3         # parents picked from the newest corpus programs ...
RECENT_MIN = 64            # ... the newest max(RECENT_MIN, 1/RECENT_DIV) of them
RECENT_DIV = 10
NDEBUG_CAP_WINDOW_S = 3600       # rolling window for ndebug vs normal corpus rate
NDEBUG_CAP_DEFAULT_RATIO = 1.5   # max ndebug per-worker corpus rate vs normal (0: off)
NDEBUG_CAP_FLOOR_PER_WORKER = 4  # hourly floor per ndebug worker so warm runs don't starve


# =========================================================================
# backend construction (poll for real pieces, fall back gracefully)
# =========================================================================

def mem_available():
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                if line.startswith("MemAvailable:"):
                    return int(line.split()[1]) * 1024
    except OSError:
        pass
    return None


# The target spec and ctl settings travel to spawned workers in the
# environment (multiprocessing uses "spawn": module globals are not shared).

def current_spec():
    j = os.environ.get("WLFZ_SPEC")
    return TargetSpec.from_json(j) if j else TargetSpec()


def set_spec(spec):
    os.environ["WLFZ_SPEC"] = spec.to_json()


def spec_from_repro(repro, fallback):
    """Spec recorded in a crash's repro.json, else `fallback`."""
    t = repro.get("target_spec")
    return TargetSpec(**t) if isinstance(t, dict) else fallback


def make_ctl():
    """Ctl source for the mutator from the target, or None."""
    spec = current_spec()
    t = targets.load(spec.target)
    samples = t.ctl_samples() if hasattr(t, "ctl_samples") else []
    gen = getattr(t, "ctl_gen", None)
    if not samples and not gen:
        return None
    return Ctl(allow=targets.ctl_policy_regexes(t), samples=samples, gen=gen,
               gen_ratio=float(os.environ.get("WLFZ_CTL_GEN_RATIO", "0")),
               weight=int(os.environ.get("WLFZ_CTL_WEIGHT", "4")),
               chain_max=getattr(t, "CTL_CHAIN_MAX", 1),
               check=getattr(t, "ctl_allowed", None))


def x11_enabled():
    """Whether the target runs an X server for `x11` ops (sway: Xwayland)."""
    t = targets.load(current_spec().target)
    f = getattr(t, "x11_enabled", None)
    return bool(f and f())


def x11_spec(spec):
    """`spec` with the target's X11 build (sway: the -xwl name of the build),
    or None when the target has no such hook or the spec names no build."""
    f = getattr(targets.load(spec.target), "x11_build", None)
    b = f(spec.build) if f and spec.build and not spec.root else None
    if not b:
        return None
    d = {k: getattr(spec, k) for k in spec.FIELDS}
    d["build"] = b
    return TargetSpec(**d)


def ndebug_spec(spec):
    """`spec` with the target's NDEBUG build (sway: the -ndebug name of the
    build), or None when the target has no such hook, the spec names no
    build or that build is not installed."""
    f = getattr(targets.load(spec.target), "ndebug_build", None)
    b = f(spec.build) if f and spec.build and not spec.root else None
    if not b:
        return None
    d = {k: getattr(spec, k) for k in spec.FIELDS}
    d["build"] = b
    return TargetSpec(**d)


def make_x11():
    """X11 op source for the mutator, or None (weight 0 or no X server)."""
    w = int(os.environ.get("WLFZ_X11_WEIGHT", "6"))
    inp = os.environ.get("WLFZ_X11_INPUT") == "1"
    kill = os.environ.get("WLFZ_X11_KILL") == "1"
    struct = os.environ.get("WLFZ_X11_STRUCT") == "1"
    return X11Gen(weight=w, input=inp, kill=kill, structure=struct) \
        if w > 0 and x11_enabled() else None


def make_upload(model):
    """Failing-upload buffer source for the mutator, or None (weight 0)."""
    w = int(os.environ.get("WLFZ_UPLOAD_FAIL_WEIGHT", "0"))
    return UploadFailGen(weight=w, globals=model.globals) if w > 0 else None


def max_wait_ms():
    """Per-program total wait cap (ms) for this worker's mutator."""
    v = os.environ.get("WLFZ_MAX_WAIT_MS")
    if v is not None and v != "":
        try:
            return max(0, int(v))
        except ValueError:
            pass
    return Mutator.MAX_WAIT_MS


def make_txn():
    """Slow-ack snippet source for the mutator (--txn-weight), or None."""
    w = int(os.environ.get("WLFZ_TXN_WEIGHT", "0"))
    if w <= 0:
        return None
    spec = current_spec()
    t = targets.load(spec.target)
    return TxnGen(weight=w, cmds=getattr(t, "txn_ctl", None),
                  timeout_ms=spec.txn_timeout or 200, wait_budget=max_wait_ms())


def make_proto(model, dmabuf=False, syncobj=False):
    """Multi-step protocol flow source for the mutator (--proto-weight), or
    None (weight 0)."""
    w = int(os.environ.get("WLFZ_PROTO_WEIGHT", "0"))
    if w <= 0:
        return None
    t = targets.load(current_spec().target)
    return ProtoGen(weight=w, globals=model.globals, input=getattr(t, "proto_input", None),
                    x11=x11_enabled(), xfer=os.environ.get("WLFZ_X11_XFER") == "1",
                    kill=os.environ.get("WLFZ_X11_KILL") == "1",
                    dmabuf=dmabuf, syncobj=syncobj)


def state_hooks(mock, force=False):
    """(state_features, env name) of the target for --state-feedback, or
    (None, None) when it is off (unless `force`) or the target has none.
    The engine sets WLFZ_STATE_FB for workers."""
    if not force and os.environ.get("WLFZ_STATE_FB", "off") == "off":
        return None, None
    if mock:
        return backend_mod.mock_state_features, backend_mod.MOCK_STATE_ENV
    t = targets.load(current_spec().target)
    fn, env = getattr(t, "state_features", None), getattr(t, "STATE_ENV", None)
    return (fn, env) if fn and env else (None, None)


def state_hash(feature):
    h = hashlib.blake2b(feature.encode(), digest_size=8).digest()
    return int.from_bytes(h, "little") % STATE_BITS


def backend_kind(build, mock):
    """Decide which backend will be used, without constructing it.
    Returns 'mock' or 'real'; raises if the real one is unusable."""
    if mock or build == "mock":
        return "mock"
    spec = current_spec()
    if not os.path.exists(spec.client):
        raise RuntimeError(
            "no wlfz-client at %s (make -C client TARGET=%s). "
            "Pass --mock to run the engine self-test without a compositor."
            % (spec.client, spec.target))
    if not spec.compositor and not hasattr(spec.module(), "Instance"):
        raise RuntimeError("target %r has no launcher; pass --compositor CMD" % spec.target)
    return "real"


def make_backend(build, worker_id, coverage, mock=False, seed=0, ubsan_halt=True, spec=None,
                 detect_leaks=False):
    """Construct a backend for the kind backend_kind() chose. No silent mock.
    `spec` (default current_spec()) may carry a per-instance variant."""
    kind = backend_kind(build, mock)
    if kind == "mock":
        return backend_mod.MockBackend(worker_id, build, coverage, seed=seed)
    spec = spec or current_spec()
    inst = spec.instance(worker_id=worker_id, coverage=coverage, ubsan_halt=ubsan_halt,
                         detect_leaks=detect_leaks)
    return backend_mod.InstanceBackend(inst, spec.client, coverage=coverage,
                                       target=spec.target)


MODEL_SOURCE = "unknown"
BACKEND_KIND = "unknown"


class _Deadline(Exception):
    """Raised to abort minimization when its time budget is exhausted."""


def apply_renderer_globals(model, spec):
    """Merge target RENDERER_GLOBALS for `spec.renderer` (capped to the
    protocol table) into `model.globals` so GPU runs bind and generate
    GPU-only protocols without making pixman runs emit skip:no_global."""
    if not spec or not spec.renderer:
        return
    rg = getattr(spec.module(), "RENDERER_GLOBALS", None)
    if not isinstance(rg, dict):
        return
    extra = rg.get(spec.renderer)
    if not extra:
        return
    model.globals = dict(model.globals)
    for name, ver in extra.items():
        it = model.iface(name)
        if it is not None:
            model.globals[name] = max(model.globals.get(name, 0), min(int(ver), it.version))


def load_model(mock=False):
    global MODEL_SOURCE
    if os.path.exists(PROTOCOLS) and not mock:
        MODEL_SOURCE = PROTOCOLS
        m = Model.load(PROTOCOLS)
        apply_renderer_globals(m, current_spec())
        return m
    if not mock and not os.path.exists(PROTOCOLS):
        # real run must not silently use the tiny test fixture
        raise RuntimeError("%s missing (make -C client); pass --mock for self-test"
                           % PROTOCOLS)
    MODEL_SOURCE = os.path.join(HERE, "testdata_protocols.json")
    m = Model.load(MODEL_SOURCE)
    apply_renderer_globals(m, current_spec())
    return m


def sig_hash_of(stack_sig, summary=None, uaf_key=None):
    """Crash bucket id: the ONE place record_crash and --known compute it.
    For heap-use-after-free reports with a parsed freed-by/allocated-by stack,
    uaf_key separates distinct bugs crashing in the same generic helper."""
    key = uaf_key or stack_sig or (summary if summary is not None else "nosig")
    return hashlib.sha1(key.encode()).hexdigest()[:12]


def hang_key(stack_sig):
    """Hang bucket id for a hang with a stack (record_hang and --known).
    Prefixed with the kind, so a hang and a crash in the same frames never
    share an entry in seen_sigs / hits."""
    return hashlib.sha1(("hang|" + stack_sig).encode()).hexdigest()[:12]


def prog_sha(prog):
    """Bucket id of a hang without a usable stack: the program itself."""
    return hashlib.sha1(prog.serialize().encode()).hexdigest()[:12]


def timeout_sig(prog):
    """Low-cardinality signature of slow ops in a program that timed out
    without a compositor hang stack (counted in client_timeouts.json)."""
    reloads = waits = raw = out_ops = rts = 0
    for l in prog.lines:
        if not l.is_op:
            continue
        if l.kind == "wait" and l.fields:
            try:
                waits += max(0, int(l.fields[0]))
            except ValueError:
                pass
        elif l.kind == "raw":
            raw += 1
        elif l.kind == "roundtrip":
            rts += 1
        elif l.kind == "ctl" and l.fields:
            cmd = l.fields[0]
            if "reload" in cmd:
                reloads += 1
            if "create_output" in cmd or " mode " in cmd or " resolution " in cmd:
                out_ops += 1
    wbin = 0 if waits == 0 else (200 if waits <= 200 else (500 if waits <= 500 else 1000))
    return "reload=%d|wait=%d|out=%d|raw=%d|rt=%d" % (
        min(reloads, 4), wbin, min(out_ops, 4), min(raw, 2), min(rts // 10 * 10, 50))


def load_known(dirs):
    """--known DIR...: DIR is a crashes/, hangs/ or state/ dir (*/repro.json)
    or a ubsan/ dir (*/site.json) from earlier runs. Returns (bucket_keys,
    ubsan_keys, info). Only confirmed crash/state buckets and confirmed hang
    buckets with a stack_sig are preloaded (a hang keyed by its program
    cannot match another program). Unreadable / half-written entries are
    skipped (a live campaign may be writing them)."""
    crash, ub = set(), set()
    info = {"dirs": list(dirs or []), "confirmed": 0, "unconfirmed_skipped": 0,
            "unreadable": 0, "name_mismatch": [], "ubsan_sites": 0}
    for d in dirs or []:
        if not os.path.isdir(d):
            sys.stderr.write("[engine] --known %s: not a directory\n" % d)
            continue
        for name in sorted(os.listdir(d)):
            sub = os.path.join(d, name)
            rj = os.path.join(sub, "repro.json")
            sj = os.path.join(sub, "site.json")
            if os.path.exists(rj):
                try:
                    r = json.load(open(rj))
                except (OSError, ValueError):
                    info["unreadable"] += 1
                    continue
                if r.get("confirmed") is not True:
                    info["unconfirmed_skipped"] += 1
                    continue
                if r.get("kind") == "hang":
                    hs = hang_stack_sig(r)
                    if not hs:
                        info["hang_nosig_skipped"] = info.get("hang_nosig_skipped", 0) + 1
                        continue
                    h = hang_key(hs)
                else:
                    h = sig_hash_of(r.get("stack_sig") or "", r.get("summary"),
                                    uaf_key=r.get("uaf_key"))
                if h != name:
                    info["name_mismatch"].append([name, h])
                    crash.add(name)          # be generous: dir name is a bucket too
                crash.add(h)
                info["confirmed"] += 1
            elif os.path.exists(sj):
                try:
                    j = json.load(open(sj))
                except (OSError, ValueError):
                    info["unreadable"] += 1
                    continue
                ub.add(j.get("key") or name)
                info["ubsan_sites"] += 1
    return crash, ub, info


# =========================================================================
# shared campaign state
# =========================================================================

class LazyPrograms:
    """Programs kept as file paths and parsed when picked.

    A parsed Program takes about twelve times its source text, and every
    worker used to keep the whole corpus (and its seeds) parsed, so each
    worker grew by its parsed copy of every new corpus program. The files
    are read again on each pick (from the page cache, shared by all
    workers); only the paths stay in memory. A sequence for rng.choice."""

    __slots__ = ("paths",)

    def __init__(self, paths=()):
        self.paths = list(paths)

    def __len__(self):
        return len(self.paths)

    def __getitem__(self, i):
        with open(self.paths[i]) as f:
            return Program.parse(f.read())

    def __delitem__(self, i):
        del self.paths[i]

    def append(self, path):
        self.paths.append(path)


X11_OP = re.compile(r"^[ \t]*x11[ \t]", re.M)
# corpus files name the instance variant that found them (a comment, which
# the client skips), for cmin to replay them on it, and any client death
# op indices (`# wlfz-died: c0@112`) for the mutator to prune dead tail ops
VARIANT_HDR = "# wlfz-variant: "
VARIANT_RE = re.compile(r"^# wlfz-variant: (\S+)[ \t]*$", re.M)
DIED_HDR = "# wlfz-died: "
DIED_RE = re.compile(r"^# wlfz-died: ([^\n]+)$", re.M)
SRV_HDR = "# wlfz-srv: "
SRV_RE = re.compile(r"^# wlfz-srv: ([^\n]+)$", re.M)


def with_variant_header(text, variant):
    """Program text with its variant header (any inherited one dropped)
    naming `variant`, after the "# wlfz v1" line."""
    lines = [l for l in text.split("\n") if not l.startswith(VARIANT_HDR)]
    if variant:
        at = 1 if lines and lines[0].strip() == "# wlfz v1" else 0
        lines.insert(at, VARIANT_HDR + variant)
    return "\n".join(lines)


def with_died_header(text, died):
    """Program text with its client-death header (any inherited one dropped)
    naming `died` (e.g. 'c0@112 c1@45'), after '# wlfz v1' / variant."""
    lines = [l for l in text.split("\n") if not l.startswith(DIED_HDR)]
    if died:
        at = 1 if lines and lines[0].strip() == "# wlfz v1" else 0
        if at < len(lines) and lines[at].startswith(VARIANT_HDR):
            at += 1
        lines.insert(at, DIED_HDR + died)
    return "\n".join(lines)


def with_srv_header(text, srv):
    """Program text with its observed server-object header (any inherited one
    dropped) naming `srv` (e.g. 'c0_wl_data_offer_0 ...' or '-'), after
    '# wlfz v1' / variant / died."""
    lines = [l for l in text.split("\n") if not l.startswith(SRV_HDR)]
    if srv is not None:
        at = 1 if lines and lines[0].strip() == "# wlfz v1" else 0
        while at < len(lines) and (lines[at].startswith(VARIANT_HDR) or lines[at].startswith(DIED_HDR)):
            at += 1
        lines.insert(at, SRV_HDR + srv)
    return "\n".join(lines)


def client_server_objs(results):
    """Extract adopted server-created object names (`cN_IFACE_K`) from
    wlfz-client result JSON (`server_objs`). Returns 'c0_... ...', '-' when
    the client ran and adopted none, or None when absent (older client / mock)."""
    if not results or not isinstance(results[0], dict):
        return None
    r = results[0]
    raw = r.get("server_objs")
    if not isinstance(raw, list):
        return None
    seen = set()
    names = []
    for nm in raw:
        if isinstance(nm, str) and nm and nm not in seen and " " not in nm:
            seen.add(nm)
            names.append(nm)
    return " ".join(names) if names else "-"


def client_deaths(results):
    """Extract earliest death op_index per client from wlfz-client result
    JSON (`protocol_errors` and `client_dead`), ignoring deaths at or after
    ops_total (implicit final sync). Returns 'c0@12 c1@34' or None."""
    if not results or not isinstance(results[0], dict):
        return None
    r = results[0]
    nt = int(r.get("ops_total", 0) or 0)
    if nt <= 0:
        return None
    first = {}
    for key in ("protocol_errors", "client_dead"):
        for e in r.get(key) or ():
            if not isinstance(e, dict):
                continue
            c = e.get("client")
            idx = e.get("op_index")
            if isinstance(c, str) and c and isinstance(idx, int) and 0 <= idx < nt:
                if c not in first or idx < first[c]:
                    first[c] = idx
    if not first:
        return None
    return " ".join("%s@%d" % (c, first[c]) for c in sorted(first))


def program_variant(text):
    """The variant a corpus program was found on (its header), or None."""
    m = VARIANT_RE.search(text)
    return m.group(1) if m else None


def has_x11_op(progs, i):
    """Whether program i of progs (a list or LazyPrograms) has an `x11` op
    (LazyPrograms: from its text, without parsing it)."""
    if isinstance(progs, LazyPrograms):
        try:
            with open(progs.paths[i]) as f:
                return bool(X11_OP.search(f.read()))
        except (OSError, ValueError):     # unreadable: priming skips it
            return False
    return any(l.kind == "x11" for l in progs[i].lines)


@contextlib.contextmanager
def bucket_lock(d):
    """Hold finding dir `d` exclusively. Several workers can record one
    bucket at once (an unconfirmed sig is retried up to 3 times), and each
    rewrites all its files; one write_meta is one hold, so a bucket is
    always one worker's. flock on the dir itself adds no file to the
    bucket and is dropped when a killed worker's fd closes."""
    os.makedirs(d, exist_ok=True)
    fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


class Shared:
    """Objects shared across worker processes."""

    def __init__(self, workers, n_maps=1, map_names=None, n_normal_cov=0,
                 n_ndebug_cov=0, ndebug_max_rate_ratio=NDEBUG_CAP_DEFAULT_RATIO,
                 ndebug_cap_floor=NDEBUG_CAP_FLOOR_PER_WORKER):
        self.n_maps = max(1, int(n_maps))
        self.map_names = list(map_names) if map_names else [None] * self.n_maps
        self.n_normal_cov = int(n_normal_cov)
        self.n_ndebug_cov = int(n_ndebug_cov)
        self.ndebug_max_rate_ratio = float(ndebug_max_rate_ratio)
        self.ndebug_cap_floor = int(ndebug_cap_floor)
        self.virgins = [mp.Array("B", b"\xff" * MAP_SIZE, lock=False)
                        for _ in range(self.n_maps)]
        self.vlocks = [mp.Lock() for _ in range(self.n_maps)]
        # per edge bit-0 miss count (1 MiB/map; count-bucket bits 1..7 retire
        # on first miss when FLAKY_COUNT_MISSES <= 1, under vlocks[map_id])
        self._misses_stride = 1 if FLAKY_COUNT_MISSES <= 1 else 8
        self.misses_maps = [mp.Array("B", MAP_SIZE * self._misses_stride, lock=False)
                            for _ in range(self.n_maps)]
        # backwards-compatible single-map aliases (map 0)
        self.virgin = self.virgins[0]
        self.vlock = self.vlocks[0]
        self.misses = self.misses_maps[0]
        mgr = mp.Manager()
        self.seen_sigs = mgr.dict()        # stack_sig_hash -> attempts|"confirmed"
        self.hits = mgr.dict()             # stack_sig_hash -> occurrences
        self.build_hits = mgr.dict()       # (stack_sig_hash, build, kind) -> occurrences
        self.ubsan_sites = mgr.dict()      # site key -> "known" | "new"
        self.ubsan_hits = mgr.dict()       # site key -> reports seen (<= 1 per boot)
        self.ubsan_build_hits = mgr.dict() # (site key, build) -> reports seen
        self.timeout_sigs = mgr.dict()     # slow-op sig -> count of no-stack client timeouts
        self.counters = mgr.dict(execs=0, crashes=0, hangs=0, corpus=0,
                                 edges=0, skips=0, parse_errs=0, start=time.time())
        # --state-feedback: one bit per state feature hash (state_hash), and
        # one per whole-checkpoint signature (counted only)
        self.states = mp.Array("B", STATE_BITS // 8, lock=False)
        self.sigs = mp.Array("B", STATE_BITS // 8, lock=False)
        self.slock = mp.Lock()
        self.clock = mp.Lock()
        self.stop = mp.Event()
        self.corpus_lock = mp.Lock()
        # Rolling 60-minute (1-minute bucket) corpus-addition counters for
        # normal vs coverage-guided ndebug workers, guarded by corpus_lock.
        self._norm_min = mp.Array("q", [-1] * 60, lock=False)
        self._norm_cnt = mp.Array("I", 60, lock=False)
        self._nd_min = mp.Array("q", [-1] * 60, lock=False)
        self._nd_cnt = mp.Array("I", 60, lock=False)

    @staticmethod
    def _window_count(arr_min, arr_cnt, now_min):
        lo = now_min - 59
        total = 0
        for i in range(60):
            m = arr_min[i]
            if lo <= m <= now_min:
                total += arr_cnt[i]
        return total

    @staticmethod
    def _window_bump(arr_min, arr_cnt, now_min):
        s = now_min % 60
        if arr_min[s] != now_min:
            arr_min[s] = now_min
            arr_cnt[s] = 1
        else:
            arr_cnt[s] += 1

    def record_corpus_add(self, is_ndebug=False, now=None):
        """Record one non-seed corpus addition in the rolling 1-hour window."""
        now_min = int((time.time() if now is None else float(now)) // 60)
        with self.corpus_lock:
            if is_ndebug:
                self._window_bump(self._nd_min, self._nd_cnt, now_min)
            else:
                self._window_bump(self._norm_min, self._norm_cnt, now_min)

    def try_claim_ndebug_corpus_slot(self, now=None):
        """Atomically check whether ndebug workers are within their proportional
        hourly corpus-addition budget and claim one slot if so. Returns False
        when ndebug additions are out of proportion to normal workers' rate."""
        now_min = int((time.time() if now is None else float(now)) // 60)
        with self.corpus_lock:
            if self.ndebug_max_rate_ratio <= 0 or self.n_ndebug_cov <= 0:
                self._window_bump(self._nd_min, self._nd_cnt, now_min)
                return True
            nd_cnt = self._window_count(self._nd_min, self._nd_cnt, now_min)
            norm_cnt = self._window_count(self._norm_min, self._norm_cnt, now_min)
            floor = max(1, self.ndebug_cap_floor * self.n_ndebug_cov)
            if self.n_normal_cov > 0:
                prop_cap = int(math.ceil(
                    self.ndebug_max_rate_ratio * norm_cnt * (self.n_ndebug_cov / self.n_normal_cov)
                ))
            else:
                prop_cap = floor
            allowed = max(floor, prop_cap)
            if nd_cnt >= allowed:
                return False
            self._window_bump(self._nd_min, self._nd_cnt, now_min)
            return True

    def corpus_rate_stats(self, now=None):
        """Rolling 1-hour corpus-addition counts and per-hour rates for normal
        vs ndebug coverage workers."""
        t = time.time() if now is None else float(now)
        now_min = int(t // 60)
        with self.corpus_lock:
            norm_cnt = self._window_count(self._norm_min, self._norm_cnt, now_min)
            nd_cnt = self._window_count(self._nd_min, self._nd_cnt, now_min)
        start = self.counters.get("start", t)
        window_s = min(float(NDEBUG_CAP_WINDOW_S), max(1.0, t - start))
        scale = 3600.0 / window_s
        norm_hr = norm_cnt * scale
        nd_hr = nd_cnt * scale
        return {
            "window_s": round(window_s, 1),
            "normal_added_1h": norm_cnt,
            "ndebug_added_1h": nd_cnt,
            "normal_per_hr": round(norm_hr, 2),
            "ndebug_per_hr": round(nd_hr, 2),
            "normal_per_worker_hr": round(norm_hr / self.n_normal_cov, 2) if self.n_normal_cov else 0.0,
            "ndebug_per_worker_hr": round(nd_hr / self.n_ndebug_cov, 2) if self.n_ndebug_cov else 0.0,
            "cap_ratio": self.ndebug_max_rate_ratio,
            "cap_floor_1h": max(1, self.ndebug_cap_floor * self.n_ndebug_cov) if self.n_ndebug_cov else 0,
        }

    def virgin_novel(self, bucketed, map_id=0):
        v = self.virgins[map_id]
        vint = int.from_bytes(bytes(v), "little")  # fast buffer copy
        return int.from_bytes(bucketed, "little") & vint

    def commit(self, bucketed, map_id=0):
        """Retire all bits present in bucketed in map `map_id`; return edges gained."""
        v = self.virgins[map_id]
        with self.vlocks[map_id]:
            vint = int.from_bytes(bytes(v), "little")
            bint = int.from_bytes(bucketed, "little")
            gained = (bint & vint)
            if gained == 0:
                return 0
            vint &= ~bint
            ctypes.memmove(v, vint.to_bytes(MAP_SIZE, "little"), MAP_SIZE)
        return gained.bit_count()

    def state_novel(self, hs):
        """The hashes in hs whose bit is not set yet."""
        st = self.states
        return {h for h in hs if not st[h >> 3] >> (h & 7) & 1}

    def state_commit(self, hs, sigs=False):
        """Set the bits of hs (in the signature map if `sigs`); return the
        hashes whose bit was new."""
        new = set()
        with self.slock:
            st = self.sigs if sigs else self.states
            for h in hs:
                b = 1 << (h & 7)
                if not st[h >> 3] & b:
                    st[h >> 3] |= b
                    new.add(h)
        return new

    def edges_seen(self, map_id=0):
        """Edge positions with at least one bucket bit retired in map `map_id`."""
        return MAP_SIZE - bytes(self.virgins[map_id]).count(0xff)

    def edges_by_map(self):
        return {self.map_names[i] or "default": self.edges_seen(i)
                for i in range(self.n_maps)}

    def total_edges_seen(self):
        return sum(self.edges_seen(i) for i in range(self.n_maps))

    def bump(self, **kw):
        with self.clock:
            for k, v in kw.items():
                self.counters[k] = self.counters.get(k, 0) + v


# =========================================================================
# worker
# =========================================================================

def build_fingerprint(spec, mock=False):
    """Content fingerprint for the instrumented compositor build + coverage map
    size, used to key a persisted virgin map across engine restarts."""
    if mock or spec.build == "mock":
        b = spec.build or "mock"
        if b.endswith(("-ndebug", "-ndebug-xwl", "-xwl")):
            return "mock:%s:%d" % (b, MAP_SIZE)
        return "mock:%d" % MAP_SIZE
    h = hashlib.sha256()
    h.update(("map:%d\0" % MAP_SIZE).encode())
    shim = os.path.join(REPO, "coverage", "build", "libcov_shim.so")
    if os.path.exists(shim):
        try:
            h.update(open(shim, "rb").read())
        except OSError:
            pass
    t = targets.load(spec.target)
    fn = getattr(t, "install_fingerprint", None)
    fp = fn(build=spec.build, root=spec.root) if fn else None
    if fp:
        h.update(fp.encode())
    elif spec.compositor:
        h.update(spec.compositor.encode())
        exe = spec.compositor.split()[0]
        if os.path.exists(exe):
            try:
                st = os.stat(exe)
                h.update(("%d:%d" % (st.st_size, st.st_mtime_ns)).encode())
            except OSError:
                pass
    else:
        return None
    return h.hexdigest()[:24]


def save_virgin(out, shared, fp, map_id=0, map_name=None, save_states=True, install_fp=None):
    """Persist shared.virgins[map_id] (and optionally shared.states) keyed to
    build fingerprint `fp`."""
    if not fp:
        return
    try:
        vpath, mpath = buildmix.virgin_paths(out, map_name)
        vtmp = vpath + ".tmp"
        vbuf = shared.virgins[map_id] if hasattr(shared, "virgins") else shared.virgin
        with open(vtmp, "wb") as f:
            f.write(bytes(vbuf))
        os.replace(vtmp, vpath)
        if save_states:
            sdata = bytes(shared.states)
            if any(sdata):
                spath = os.path.join(out, STATES_FILE)
                stmp = spath + ".tmp"
                with open(stmp, "wb") as f:
                    f.write(sdata)
                os.replace(stmp, spath)
        meta = {
            "fingerprint": fp, "map_size": MAP_SIZE,
            "edges": shared.edges_seen(map_id) if hasattr(shared, "virgins") else shared.edges_seen(),
            "ts": time.time(),
        }
        if map_name:
            meta["name"] = map_name
        if install_fp:
            meta["install_fingerprint"] = install_fp
        atomic_json(mpath, meta, indent=2)
    except OSError:
        pass


def load_states_bin(out, shared):
    """Load persisted states.bin into shared.states if present."""
    spath = os.path.join(out, STATES_FILE)
    try:
        sdata = open(spath, "rb").read()
        if len(sdata) == STATE_BITS // 8:
            with shared.slock:
                ctypes.memmove(shared.states, sdata, len(sdata))
            return True
    except OSError:
        pass
    return False


def load_virgin(out, shared, fp, map_id=0, map_name=None, load_states=True):
    """Load persisted virgin (and optionally states) bitmap if it matches `fp`
    and MAP_SIZE. For named maps, falls back to legacy virgin.bin when its
    fingerprint matches `fp`."""
    if not fp:
        return False
    candidates = [buildmix.virgin_paths(out, map_name)]
    if map_name:
        candidates.append(buildmix.virgin_paths(out, None))
    data = None
    for vpath, mpath in candidates:
        try:
            meta = json.load(open(mpath))
            if meta.get("fingerprint") != fp or meta.get("map_size") != MAP_SIZE:
                continue
            raw = open(vpath, "rb").read()
            if len(raw) != MAP_SIZE:
                continue
            data = raw
            break
        except (OSError, ValueError):
            continue
    if data is None:
        return False
    vbuf = shared.virgins[map_id] if hasattr(shared, "virgins") else shared.virgin
    vlock = shared.vlocks[map_id] if hasattr(shared, "vlocks") else shared.vlock
    with vlock:
        ctypes.memmove(vbuf, data, MAP_SIZE)
    if load_states:
        load_states_bin(out, shared)
    return True


def default_ipcsub_workers(workers):
    """Default number of workers running the target's passive IPC subscriber:
    about a quarter of `workers` (ceil(workers / 4), so 4/16, 2/6, 1/4, 1/1)."""
    return (workers + 3) // 4 if workers > 0 else 0


def select_ipcsub_wids(workers, n_ipcsub, cov_wids=None):
    """Pick `n_ipcsub` worker IDs evenly spread across `cov_wids` (preferring
    coverage workers over non-coverage ones so IPC subscriber coverage is
    captured without cluttering worker 0 unless all workers have it)."""
    if n_ipcsub <= 0 or workers <= 0:
        return set()
    n_ipcsub = min(n_ipcsub, workers)
    if cov_wids is None:
        pool_a, pool_b = list(range(workers)), []
    else:
        cov_set = set(cov_wids)
        pool_a = [w for w in range(workers) if w in cov_set]
        pool_b = [w for w in range(workers) if w not in cov_set]
    out = set()
    for pool, need in ((pool_a, min(n_ipcsub, len(pool_a))),
                       (pool_b, max(0, n_ipcsub - len(pool_a)))):
        n_p = len(pool)
        if not n_p or need <= 0:
            continue
        for j, wid in enumerate(pool):
            if (j * need) // n_p != ((j + 1) * need) // n_p:
                out.add(wid)
    return out


class Worker:
    def __init__(self, wid, build, out, shared, seeds, coverage, restart_n,
                 last_k, mock, run_until, rng_seed=1234, ubsan_nonfatal=False,
                 config_variants=False, state_checks=None, exit_reports=False,
                 x11_spec=None, ndebug_spec=None, primers=None, skip_prime=False,
                 state_feedback=True, lsan=False, txn_timeout=None, max_wait_ms=None,
                 nogesture=False, build_name=None, worker_spec=None, map_id=0,
                 write_seed_copies=True, cross_builds=None, ndebug_cov=False,
                 ipcsub=None):
        self.wid = wid
        self.nogesture = bool(nogesture)   # --nogesture-workers: no gesture bindings
        self.ipcsub = None if ipcsub is None else bool(ipcsub)  # --ipcsub-workers
        self.build_name = build_name       # --build-mix slot name (e.g. "giga", "master")
        self.worker_spec = worker_spec     # --build-mix per-worker TargetSpec
        self.map_id = 0 if map_id is None else int(map_id)
        self.write_seed_copies = bool(write_seed_copies)
        self.cross_builds = cross_builds   # --build-mix slot dicts for cross-build replay
        self.ndebug_cov = bool(ndebug_cov) # --build-mix: own virgin map + corpus saving
        # (wid, has X11) of the workers that prime the corpus from the
        # seeds, which they split; None: worker 0 primes them all
        self.primers = primers
        self.skip_prime = skip_prime
        self._state_feedback_enabled = state_feedback
        self.lsan = bool(lsan)
        self.txn_timeout = int(txn_timeout) if txn_timeout is not None else None
        self.max_wait_ms = int(max_wait_ms) if max_wait_ms is not None else None
        self.config_variants = config_variants
        self.x11_spec = x11_spec       # --x11-workers: this worker's X11 spec
        self.ndebug_spec = ndebug_spec  # --ndebug-workers: this worker's NDEBUG spec
        self.state_checks = state_checks
        self.exit_reports = exit_reports
        self.build = build
        self.out = out
        self.sh = shared
        self.coverage = coverage
        self.restart_n = restart_n
        self.last_k = last_k
        self.mock = mock
        self.run_until = run_until
        self.rng_seed = rng_seed
        self.rng = random.Random(rng_seed + wid)
        self.ubsan_nonfatal = ubsan_nonfatal
        self.model = load_model(mock)
        self.mut = self._make_mutator()
        self.corpus_dir = os.path.join(out, "corpus")
        self.crash_dir = os.path.join(out, "crashes")
        self.hang_dir = os.path.join(out, "hangs")
        self.work = os.path.join(out, "worker%d" % wid)
        os.makedirs(self.work, exist_ok=True)
        self.seeds = seeds
        self.history = []     # programs run since the last compositor start
        self.cases_since_start = 0
        self.bk = None
        self._corpus_names = set()     # corpus file names in self._corpus
        self._corpus = LazyPrograms()  # the corpus, parsed when picked
        self._local = {}               # batched counters
        self._last_flush = time.time()
        self._calib = None             # fixed calibration program (coverage mode)
        self._calib_ref = None         # edge set from first boot
        self._per_boot = False         # fell back to per-boot virgin?
        self._local_virgin = None      # cov.Virgin used only in per-boot mode
        self._seed_progs = None        # seeds (LazyPrograms), until the corpus has programs
        self._init_extra()

    def _init_extra(self):
        """State added for long runs; also called by _solo_worker()."""
        self.ubsan_nonfatal = getattr(self, "ubsan_nonfatal", False)
        self._local_misses = None      # misses without a shared map (flaky_retire)
        # instance variant: with --config-variants a new one is drawn (from
        # its own rng) for every fuzzing boot; confirmation and minimization
        # boots keep the variant of the instance that found the case.
        # Otherwise the spec's (--variant, or the one in a repro.json).
        self.config_variants = getattr(self, "config_variants", False)
        self.variant = current_spec().variant
        self.nogesture = getattr(self, "nogesture", False)
        if self.nogesture:
            self.variant = self._no_gesture(self.variant)
        self.vrng = random.Random("variants:%d:%d" % (getattr(self, "rng_seed", 0), self.wid))
        self.ubsan_dir = os.path.join(self.out, "ubsan")
        self._ub_local_hits = {}       # site key -> hits not yet flushed
        self._ub_local_build_hits = {} # (site key, build_label) -> hits not yet flushed
        self._ub_have = set()          # site keys already known/recorded
        self.build_name = getattr(self, "build_name", None)
        self.worker_spec = getattr(self, "worker_spec", None)
        self.map_id = getattr(self, "map_id", 0)
        self.write_seed_copies = getattr(self, "write_seed_copies", True)
        self.cross_builds = getattr(self, "cross_builds", None)
        self.ndebug_cov = getattr(self, "ndebug_cov", False)
        self.ipcsub = getattr(self, "ipcsub", None)
        self._pending_ubsan_cross = []
        self.rq = ReqStats()
        self._rq_path = os.path.join(self.work, "reqstats.json")
        self._last_periodic = time.time()
        # state checks (--state-checks: the target's check names, None: off)
        # and exit reports (ASan output while the compositor exits on a
        # restart, --exit-reports)
        self.state_checks = getattr(self, "state_checks", None)
        self.exit_reports = getattr(self, "exit_reports", False)
        self.state_dir = os.path.join(self.out, "state")
        self._state_prev = set()       # post-program violations of the last case
        self._cp_viol = []             # checkpoint violations of the last exec
        self._cp_state = None          # the state they were seen in
        self._cp_enum = {}             # invalid-enum details of the last exec
        self._fuzz_boot = False        # the instance is a fuzzing one (not a re-run)
        self._boots = 0
        # --state-feedback: off, observe (count states only) or keep (also
        # keep programs that reach a new state); per-worker toggle lets
        # --state-feedback-workers enable it on a subset of workers.
        if getattr(self, "_state_feedback_enabled", True):
            self.state_mode = os.environ.get("WLFZ_STATE_FB", "off")
            self.state_max_share = float(os.environ.get("WLFZ_STATE_MAX_SHARE", "0") or 0)
            self.state_fn, self.state_env = state_hooks(getattr(self, "mock", False))
        else:
            self.state_mode = "off"
            self.state_max_share = 0.0
            self.state_fn, self.state_env = None, None
        # client env for runs outside exec_prog (calibration, confirmation,
        # minimization): checkpoints run, so they replay the same requests
        self.replay_env = {self.state_env: os.devnull} if self.state_fn else None
        self.last_states = None        # state hashes of the last exec_prog
        self.last_sigs = set()         # signature hashes of the last exec_prog
        self._last_feats = {}          # hash -> feature string, recent execs
        self._states_local = set()     # hashes known to be set in the shared map
        self._state_path = os.path.join(self.work, "cur.state")
        self._state_logged = 0

    def _vbuf(self):
        return self.sh.virgins[self.map_id] if hasattr(self.sh, "virgins") else self.sh.virgin

    def _vlock(self):
        return self.sh.vlocks[self.map_id] if hasattr(self.sh, "vlocks") else self.sh.vlock

    def _misses_buf(self):
        if hasattr(self.sh, "misses_maps"):
            return self.sh.misses_maps[self.map_id]
        return getattr(self.sh, "misses", None)

    def novel(self, bucketed):
        """Return new bucket bits as an int (0 if nothing new)."""
        if self._per_boot:
            if not self._local_virgin:
                return 0
            nb = self._local_virgin.novelty(bucketed)
            return int.from_bytes(nb, "little") if nb else 0
        if hasattr(self.sh, "virgins"):
            return self.sh.virgin_novel(bucketed, map_id=self.map_id)
        return self.sh.virgin_novel(bucketed)

    def virgin_int(self):
        """The bits not seen yet, as an int (one read of the map)."""
        if self._per_boot:
            return self._local_virgin._vint if self._local_virgin else 0
        return int.from_bytes(bytes(self._vbuf()), "little")

    def commit_cov(self, bucketed):
        if self._per_boot:
            return self._local_virgin.commit(bucketed) if self._local_virgin else 0
        if hasattr(self.sh, "virgins"):
            return self.sh.commit(bucketed, map_id=self.map_id)
        return self.sh.commit(bucketed)

    def flaky_retire(self, bits):
        """Count one more missed re-run for each bit of `bits` (new bits
        only one of a case's two runs had); return those that have now
        missed FLAKY_MISSES times, as an int, for the caller to retire."""
        if not bits:
            return 0
        stride = getattr(self.sh, "_misses_stride", 8)
        m = None if self._per_boot else self._misses_buf()
        if m is None:
            stride = 1 if FLAKY_COUNT_MISSES <= 1 else 8
            if self._local_misses is None or len(self._local_misses) != MAP_SIZE * stride:
                self._local_misses = bytearray(MAP_SIZE * stride)
            m = self._local_misses
        elif len(m) == MAP_SIZE:
            stride = 1
        b = bits.to_bytes(MAP_SIZE, "little")
        out = bytearray(MAP_SIZE)
        with self._vlock():
            for mo in re.finditer(rb"[^\x00]", b):
                i = mo.start()
                v = b[i]
                if stride == 1:
                    if v & 0xfe:
                        out[i] |= v & 0xfe
                    if v & 1:
                        n = m[i] + 1
                        m[i] = min(n, 255)
                        if n >= FLAKY_MISSES:
                            out[i] |= 1
                else:
                    while v:
                        low = v & -v
                        v ^= low
                        bit = low.bit_length() - 1
                        k = i * 8 + bit
                        n = m[k] + 1
                        m[k] = min(n, 255)
                        limit = FLAKY_MISSES if bit == 0 else FLAKY_COUNT_MISSES
                        if n >= limit:
                            out[i] |= low
        return int.from_bytes(out, "little")

    def novel_states(self, hs):
        """The state hashes in hs no program reached before."""
        cand = hs - self._states_local
        if not cand:
            return set()
        new = self.sh.state_novel(cand)
        self._states_local |= cand - new
        return new

    def commit_states(self, hs):
        hs = hs - self._states_local
        if not hs:
            return 0
        new = self.sh.state_commit(hs)
        self._states_local |= hs
        if new:
            self.bump(states=len(new))
            self._log_states(new)
        return len(new)

    def commit_sigs(self, hs):
        if hs:
            new = self.sh.state_commit(hs, sigs=True)
            if new:
                self.bump(state_sigs=len(new))

    def _log_states(self, hs):
        """Append new state features to worker<N>/states.txt (bounded)."""
        if self._state_logged >= STATE_LOG_MAX:
            return
        feats = sorted(self._last_feats.get(h, "?") for h in hs)
        feats = feats[:STATE_LOG_MAX - self._state_logged]
        self._state_logged += len(feats)
        try:
            with open(os.path.join(self.work, "states.txt"), "a") as f:
                f.write("".join(x + "\n" for x in feats))
        except OSError:
            pass

    def state_room(self):
        """May another state-only program join the corpus (--state-max-share)?"""
        if self.state_max_share <= 0:
            return True
        c = self.sh.counters
        return c.get("state_kept", 0) < self.state_max_share * max(1, c.get("corpus", 0))

    def bump(self, **kw):
        for k, v in kw.items():
            self._local[k] = self._local.get(k, 0) + v
        if time.time() - self._last_flush > 1.0:
            self.flush_counters()

    def flush_counters(self, force_periodic=False):
        if self._local:
            self.sh.bump(**self._local)
            self._local = {}
        self._last_flush = time.time()
        if self._ub_local_hits or self._ub_local_build_hits:
            with self.sh.vlock:
                for k, v in self._ub_local_hits.items():
                    self.sh.ubsan_hits[k] = self.sh.ubsan_hits.get(k, 0) + v
                ubh = getattr(self.sh, "ubsan_build_hits", None)
                if ubh is not None:
                    for bk, v in self._ub_local_build_hits.items():
                        ubh[bk] = ubh.get(bk, 0) + v
            self._ub_local_hits = {}
            self._ub_local_build_hits = {}
        if force_periodic or time.time() - self._last_periodic > PERIODIC_S:
            self._last_periodic = time.time()
            if self.rq.dirty:
                try:
                    self.rq.build_label = self.build_label()
                    self.rq.renderer = self.spec().renderer_name()
                    self.rq.write(self._rq_path)
                except OSError:
                    pass

    # --- non-fatal UBSan sites (cheap class: dedupe by loc+type, no minimize)
    def collect_ubsan(self, prog):
        if not self.ubsan_nonfatal or self.bk is None:
            return
        for site in self.bk.ubsan_scan() or []:
            self.record_ubsan(prog, site)

    def record_ubsan(self, prog, site):
        k = site["key"]
        bl = self.build_label()
        self._ub_local_hits[k] = self._ub_local_hits.get(k, 0) + 1
        self._ub_local_build_hits[(k, bl)] = self._ub_local_build_hits.get((k, bl), 0) + 1
        self._local["ubsan_reports"] = self._local.get("ubsan_reports", 0) + 1
        if k in self._ub_have:
            return
        self._ub_have.add(k)
        with self.sh.vlock:
            st = self.sh.ubsan_sites.get(k)
            if st is None:
                self.sh.ubsan_sites[k] = "new"
        if st is not None:
            return
        self._local["ubsan_sites"] = self._local.get("ubsan_sites", 0) + 1
        d = os.path.join(self.ubsan_dir, k)
        os.makedirs(d, exist_ok=True)
        # save last-K context (triggering program last; collect_ubsan runs
        # before prog is appended to self.history)
        hist = list(self.history)
        if not hist or hist[-1] is not prog:
            hist.append(prog)
        orig_progs = hist[-self.last_k:]
        self._write_programs(d, orig_progs, sub="orig")
        with open(os.path.join(d, "program.wlfz"), "w") as f:
            f.write(prog.serialize())
        meta = {
            "key": k, "loc": site.get("loc"), "type": site.get("type"),
            "summary": site.get("summary"), "stack_sig": site.get("stack_sig"),
            "first_seen_ts": time.time(), "hits": 1, "build": self.build,
            "target_spec": json.loads(self.spec().to_json()), "variant": self.variant,
            "worker": self.wid, "history_len": len(self.history),
            "orig_programs": ["orig/%03d.wlfz" % i for i in range(len(orig_progs))]}
        if self.build_name:
            meta["build_name"] = self.build_name
            meta["build_label"] = bl
        atomic_json(os.path.join(d, "site.json"), meta, indent=2)
        with open(os.path.join(d, "report.txt"), "w") as f:
            f.write(("build: %s\n" % bl if self.build_name else "") + site.get("report", ""))
        self._write_variant(d, self.variant)
        if self.cross_builds and self.build_name and len(self.cross_builds) > 1:
            self._pending_ubsan_cross.append((d, dict(site), list(orig_progs), self.spec()))

    # --- corpus access (file paths; only new files are added, oldest first)
    def load_corpus(self):
        now = time.time()
        if self._corpus and now - getattr(self, "_corpus_scan", 0) < CORPUS_SCAN_S:
            return self._corpus      # own saves are added by save_corpus
        self._corpus_scan = now
        if os.path.isdir(self.corpus_dir):
            new = []
            for fn in os.listdir(self.corpus_dir):
                # ".id_*" files are saves in progress (save_corpus)
                if (fn.endswith(".wlfz") and not fn.startswith(".")
                        and fn not in self._corpus_names):
                    p = os.path.join(self.corpus_dir, fn)
                    try:
                        new.append((os.stat(p).st_mtime, p, fn))
                    except OSError:
                        continue
            for _, p, fn in sorted(new):
                self._corpus_names.add(fn)
                self._corpus.append(p)
        return self._corpus

    def has_x(self):
        """Whether this worker's instances run an X server (its spec's)."""
        if getattr(self, "_has_x", None) is None:
            self._has_x = x11_enabled()
        return self._has_x

    def pick_parent(self, progs):
        """A parent from progs (oldest first): one of the newest
        RECENT_SHARE of the time, else any. A worker without an X server
        drops the programs with `x11` ops from its list (they would only
        be skipped there; the X11 workers fuzz them)."""
        while len(progs):
            n = len(progs)
            if n > RECENT_MIN and self.rng.random() < RECENT_SHARE:
                i = n - 1 - self.rng.randrange(max(RECENT_MIN, n // RECENT_DIV))
            else:
                i = self.rng.randrange(n)
            try:
                p = progs[i]
            except Exception:
                del progs[i]
                continue
            if not self.has_x() and any(l.kind == "x11" for l in p.lines):
                del progs[i]
                self.bump(x11_parents_dropped=1)
                continue
            return p
        return None

    def _load_corpus_OLD(self):
        progs = []
        for d in (self.corpus_dir,):
            if os.path.isdir(d):
                for fn in sorted(os.listdir(d)):
                    if fn.endswith(".wlfz"):
                        try:
                            progs.append(Program.parse(open(os.path.join(d, fn)).read()))
                        except Exception:
                            pass
        return progs

    def _last_saved_seq(self):
        """The highest number among this worker id's corpus files, 0 if none."""
        pat = re.compile(r"id_w%d_(\d+)_" % self.wid)
        return max((int(m.group(1)) for m in map(pat.match, os.listdir(self.corpus_dir)) if m),
                   default=0)

    def save_corpus(self, prog, tag, found=True, died=None, srv=None):
        """Save prog to the corpus; `found`: on this instance, whose
        variant, client-death op indices and observed server objects its
        headers then name (else, a seed: variant kept as is; explicit
        died/srv recorded when given)."""
        if getattr(self, "ndebug_spec", None) is not None and not getattr(self, "ndebug_cov", False):
            return None    # single-build NDEBUG worker only reads the corpus
        os.makedirs(self.corpus_dir, exist_ok=True)
        # monotonic per-worker counter avoids an O(n) listdir on every save;
        # it goes on where an earlier run into this directory stopped
        if getattr(self, "_save_seq", None) is None:
            self._save_seq = self._last_saved_seq()
        self._save_seq += 1
        fn = "id_w%d_%08d_%s.wlfz" % (self.wid, self._save_seq, tag)
        tmp = os.path.join(self.corpus_dir, ".%s.%d" % (fn, os.getpid()))
        with open(tmp, "w") as f:
            text = prog.serialize()
            if found:
                text = with_variant_header(text, self.variant)
                d_hdr = died if died is not None else getattr(self, "_last_died", None)
                text = with_died_header(text, d_hdr)
                s_hdr = srv if srv is not None else getattr(self, "_last_srv", None)
                text = with_srv_header(text, s_hdr)
            else:
                if died is not None:
                    text = with_died_header(text, died)
                if srv is not None:
                    text = with_srv_header(text, srv)
            f.write(text)
        os.replace(tmp, os.path.join(self.corpus_dir, fn))  # atomic; readers skip partials
        if fn not in self._corpus_names:
            self._corpus_names.add(fn)
            self._corpus.append(os.path.join(self.corpus_dir, fn))
        self.bump(corpus=1)
        return fn

    # --- backend lifecycle
    def spec(self):
        """The target spec of the current instance (with its variant)."""
        base = (getattr(self, "ndebug_spec", None)
                or getattr(self, "x11_spec", None)
                or getattr(self, "worker_spec", None)
                or current_spec())
        txn = getattr(self, "txn_timeout", None)
        if txn is not None and base.txn_timeout != txn:
            base = base.with_txn_timeout(txn)
        return base.with_variant(self.variant)

    def build_label(self):
        """This worker's build for execs_by_build and hits_by_build: the
        build name (prefixed with the --build-mix slot name when set),
        plus +RENDERER when instances do not run the default renderer
        (GPU and pixman findings stay apart)."""
        r = self.spec().renderer
        base = ("%s:%s" % (self.build_name, self.build)) if self.build_name else str(self.build)
        return base + ("+" + r if r else "")

    def _build_metric_key(self):
        return self.build_name or self.build_label()

    def _no_gesture(self, variant):
        """`variant` without gesture bindings, when the target can."""
        fn = getattr(current_spec().module(), "no_gesture_variant", None)
        return fn(variant) if fn else variant

    def pick_variant(self):
        t = current_spec().module()
        self.variant = t.instance_variant(self.vrng, ubsan_halt=not self.ubsan_nonfatal)
        if self.nogesture:
            self.variant = self._no_gesture(self.variant)
        try:
            with open(os.path.join(self.work, "variants.log"), "a") as f:
                f.write("%d %s\n" % (time.time(), self.variant))
        except OSError:
            pass

    def boot(self, calibrate=True, detect_leaks=False):
        t0 = time.monotonic()
        reason = getattr(self, "_boot_reason", "periodic")
        self._boot_reason = "periodic"
        if self.bk is not None:
            # a fuzzing instance stopped on a restart: did it crash or leak
            # while exiting? (re-run instances are checked by reproduces)
            ex = self.bk.stop(collect_exit=(self.exit_reports or self.lsan) and self._fuzz_boot)
            self._fuzz_boot = False
            if ex:
                self.record_exit(list(self.history), ex)
                self.bk.stop()
            self.bk = None
        self._fuzz_boot = calibrate
        self._state_prev = set()
        tries = 0
        while True:
            # calibrate=True is a fuzzing boot; the others re-run a finding
            if calibrate and self.config_variants:
                self.pick_variant()
            use_lsan = (self.lsan and calibrate) or detect_leaks
            bk = make_backend(self.build, self.wid, self.coverage, self.mock,
                              seed=self.rng.randrange(1 << 30),
                              ubsan_halt=not self.ubsan_nonfatal, spec=self.spec(),
                              **({"detect_leaks": True} if use_lsan else {}))
            try:
                bk.start()
                self.bk = bk
                break
            except BootCrash as exc:
                if not calibrate:
                    raise
                self.record_boot_crash(exc)
                tries += 1
                if tries >= BOOT_CRASH_MAX or self.sh.stop.is_set():
                    raise
                sys.stderr.write("[worker %d] boot crash (%d/%d): %s; retrying\n" % (
                    self.wid, tries, BOOT_CRASH_MAX,
                    (exc.status or {}).get("summary", "crash")[:120]))
        # the fuzzing loop's first runs are not replays (backend.replay)
        self.bk.replay = not calibrate
        # coverage is only real if the backend actually provides it
        self.coverage = getattr(self.bk, "coverage", self.coverage)
        self.history = []
        self.cases_since_start = 0
        self._boots += 1
        # calibration is only for the fuzzing loop; confirmation/minimize boots
        # must match exactly what run.sh does (a plain cold boot).
        if calibrate and self.coverage:
            self._calibrate()
        if calibrate:
            ms = max(0, int((time.monotonic() - t0) * 1000))
            bk_key = self._build_metric_key()
            inc = {"reboots_b:" + bk_key: 1, "reboot_ms_b:" + bk_key: ms}
            if reason in ("crash", "known_crash"):
                inc["crash_reboots_b:" + bk_key] = 1
                inc["crash_reboot_ms_b:" + bk_key] = ms
            if reason == "known_crash":
                inc["known_crash_reboots_b:" + bk_key] = 1
                inc["known_crash_reboot_ms_b:" + bk_key] = ms
            self.bump(**inc)
        if self._per_boot:
            import cov as _cov
            self._local_virgin = _cov.Virgin()
            self._local_misses = None

    def _calibrate(self):
        """Run a fixed program on the fresh boot and check that its edge set is
        *contained* in a reference built from the first two boots. Two
        consecutive low-containment boots -> fall back to a per-boot virgin map.
        Containment (not Jaccard) tolerates benign per-boot workload variance."""
        if self._calib is None:
            self._calib = self._calib_program()
        try:
            self.bk.cov_reset()
            path = os.path.join(self.work, "calib.wlfz")
            with open(path, "w") as f:
                f.write(self._calib.serialize())
            self.bk.run_client([path], os.path.join(self.work, "calib.jsonl"), timeout=8,
                               env=self.replay_env)
            self.bk.settle()
            es = frozenset(i for i, v in enumerate(self.bk.cov_read()) if v)
        except Exception:
            return
        if not es:
            return
        if self._calib_ref is None:
            self._calib_ref = es          # first boot seeds the reference
            return
        if len(self._calib_ref) < 4000:   # grow reference across first 2 boots
            self._calib_ref = self._calib_ref | es
            return
        contained = len(es & self._calib_ref) / max(1, len(es))
        if contained < 0.9:
            self._calib_miss = getattr(self, "_calib_miss", 0) + 1
        else:
            self._calib_miss = 0
        if self._calib_miss >= 2 and not self._per_boot:
            self._per_boot = True
            self.sh.bump(per_boot_fallback=1)
            sys.stderr.write("[worker %d] calibration containment %.2f < 0.9 x2: "
                             "per-boot coverage mode\n" % (self.wid, contained))

    def _calib_program(self):
        g = self.model.globals
        comp = next((n for n in g if n == "wl_compositor"), None)
        lines = ["# wlfz v1 calibration", "connect c0"]
        if comp:
            lines += ["bind c0 cp wl_compositor %d" % g[comp],
                      "req cp.create_surface new:s", "roundtrip c0"]
        else:
            lines += ["roundtrip c0"]
        return Program.parse("\n".join(lines) + "\n")

    # --- one execution; returns (bucketed|None, rc, status)
    def lock_violations(self, results):
        """The client's own checks, as state violations: lock_leaks (input
        a client got while another client's session lock was in effect)
        as lock:leak(EVENT), and xfer faults (`xfercheck`: data
        transfers cut short, readers left without EOF, the compositor
        keeping transfer pipes or X windows) as xfer:FAULT. The client
        sees them on any compositor, so a target without named checks
        always gets them; one with them, those named (lock_leak,
        xfer_FAULT)."""
        if not self.state_checks:
            return []
        if not hasattr(self, "_client_checks"):
            fn = getattr(targets.load(current_spec().target), "state_check_names", None)
            try:
                self._client_checks = None if fn is None else fn(self.state_checks)
            except ValueError:
                self._client_checks = frozenset()
        return client_violations(results, self._client_checks)

    def exec_prog(self, prog):
        path = os.path.join(self.work, "cur.wlfz")
        with open(path, "w") as f:
            f.write(prog.serialize())
        res_path = os.path.join(self.work, "cur.jsonl")
        if self.coverage:
            self.bk.cov_reset()
        self._cp_viol, self._cp_state = [], None
        self._cp_enum = {}
        self._last_died = None
        self._last_srv = None
        env = None
        if self.state_fn:
            try:
                os.unlink(self._state_path)
            except FileNotFoundError:
                pass
            env = {self.state_env: self._state_path}
        rc, results = self.bk.run_client([path], res_path, timeout=8,
                                         on_checkpoint=self._checkpoint
                                         if self.state_checks else None, env=env)
        self.bump(**{"execs_build:" + self.build_label(): 1,
                     "execs_b:" + self._build_metric_key(): 1})
        if rc < 0:
            self.bump(client_crashes=1)
        elif rc == 3:
            self.bump(client_connect_failed=1)
        elif rc == 4:
            self.bump(client_internal_err=1)
        if self.state_fn:
            try:
                feats, sigs = self.state_fn(self._state_path, prog)
            except Exception:
                feats, sigs = set(), set()
            if len(self._last_feats) > 4096:    # keep the previous exec's
                self._last_feats = {h: self._last_feats[h] for h in
                                    (self.last_states or ()) if h in self._last_feats}
            hs = {state_hash(f): f for f in feats}
            self._last_feats.update(hs)
            self.last_states = set(hs)
            self.last_sigs = {state_hash(x) for x in sigs}
            self.commit_sigs(self.last_sigs)
        state = self.bk.settle()
        raw = self.bk.cov_read() if self.coverage else cov.ZERO
        status = self.bk.status()
        bucketed = classify(raw) if self.coverage else None
        # before any reboot (which deletes the instance dir and its logs)
        self.collect_ubsan(prog)
        lv = self.lock_violations(results)
        if self.state_checks and results:
            lv = sorted(set(lv) | set(self.bk.client_state_check(results, self.state_checks)))
        if lv:
            self._cp_viol = sorted(set(self._cp_viol) | set(lv))
            if self._cp_state is None:
                self._cp_state = self.bk.last_state()
            if results:
                self._cp_enum.update(client_enum_details(results))
        if results:
            self._last_died = client_deaths(results)
            self._last_srv = client_server_objs(results)
            try:
                self.rq.account(prog, results[0], self.model)
            except Exception:
                pass
            nt = int(results[0].get("ops_total", 0) or 0)
            nsk = sum(1 for e in (results[0].get("skipped") or [])
                      if isinstance(e, list) and e and isinstance(e[0], int) and e[0] < nt)
            self.bump(ops=nt, skips=nsk)   # every exec: skips/ops is the skip ratio
            k = results[0].get("x11")
            k = k.get("kill") if isinstance(k, dict) else None
            if isinstance(k, dict):
                self.bump(x11_kills=k.get("server", 0) + k.get("wm", 0),
                          x11_kills_young=k.get("young", 0), x11_kills_back=k.get("back", 0),
                          x11_kills_client=k.get("client", 0))
        return bucketed, rc, state, status, results

    def _checkpoint(self, _i):
        """The program's windows are still up: check the state, without
        crediting the IPC requests' coverage to the program."""
        snap = self.bk.cov_read() if self.coverage else None
        v = self.bk.state_check("checkpoint", self.state_checks, ignore=self._state_prev)
        cmd = self.bk.checkpoint_cmd()
        if v:
            self._cp_viol = v
            self._cp_state = self.bk.last_state()
        if snap is not None:
            self.bk.cov_restore(snap)
        return cmd

    def _make_mutator(self):
        """A mutator for the current spec: its ctl, x11 and proto sources,
        and so its method weights, depend on the target and build."""
        dmabuf = (current_spec().renderer_name() != "pixman"
                  and os.access("/dev/udmabuf", os.R_OK | os.W_OK))
        drm_dev = (os.environ.get("WLFZ_DRM_RENDER_DEV")
                   or os.environ.get("WLFZ_SWAY_RENDER_DEVICE")
                   or "/dev/dri/renderD128")
        syncobj = (current_spec().renderer_name() != "pixman"
                   and "wp_linux_drm_syncobj_manager_v1" in self.model.globals
                   and os.access(drm_dev, os.R_OK | os.W_OK))
        return Mutator(self.model, make_ctl(), corpus=[], rng=self.rng, x11=make_x11(),
                       upload=make_upload(self.model),
                       txn=make_txn(),
                       proto=make_proto(self.model, dmabuf=dmabuf, syncobj=syncobj),
                       max_wait_ms=max_wait_ms(), dmabuf=dmabuf, syncobj=syncobj)

    def _apply_spec(self):
        """Switch this process to its --build-mix, --x11-workers,
        --ndebug-workers, --fast-txn-workers, --ipcsub-workers or
        wait-budget settings (the parent built the Worker under the main
        spec)."""
        if getattr(self, "ipcsub", None) is not None:
            env_name = getattr(current_spec().module(), "IPCSUB_ENV", None)
            if env_name:
                os.environ[env_name] = "1" if self.ipcsub else "0"
        if (self.worker_spec is None and self.x11_spec is None
                and self.ndebug_spec is None and self.txn_timeout is None
                and self.max_wait_ms is None):
            return
        if self.worker_spec is not None:
            set_spec(self.worker_spec)
            self.build = self.worker_spec.build
            self.variant = self.worker_spec.variant
            if self.nogesture:
                self.variant = self._no_gesture(self.variant)
        if self.x11_spec is not None:
            # this process only: its instances, findings (repro.json,
            # run.sh) and mutator use the X11 build
            set_spec(self.x11_spec)
            self.build = self.x11_spec.build
        if self.ndebug_spec is not None:
            # this process only: the NDEBUG build. In single-build mode
            # (ndebug_cov=False) its edges would pollute the shared map, so
            # coverage is off and save_corpus refuses. Under --build-mix
            # (ndebug_cov=True) it has its own <slot>-ndebug virgin map and
            # may add rate-capped programs to the shared corpus; state
            # feedback stays off so ndebug focuses on edge coverage.
            set_spec(self.ndebug_spec)
            self.build = self.ndebug_spec.build
            if not getattr(self, "ndebug_cov", False):
                self.coverage = False
            self.state_mode = "off"
            self.state_fn = self.state_env = self.replay_env = None
        if self.txn_timeout is not None:
            set_spec(current_spec().with_txn_timeout(self.txn_timeout))
        if self.max_wait_ms is not None:
            os.environ["WLFZ_MAX_WAIT_MS"] = str(self.max_wait_ms)
        # the mutator was built under the parent's spec: rebuild it, or its
        # sources and weights stay the main build's (an X11 worker never
        # drew m_x11, whose weight was 0 there)
        self.mut = self._make_mutator()

    def run(self):
        signal.signal(signal.SIGTERM, lambda *a: self.sh.stop.set())
        self._apply_spec()
        try:
            self._boot_reason = "init"
            self.boot()
            self._seed_progs = self._load_seeds()
            if not self._seed_progs:
                self._seed_progs = [self.mut.generate() for _ in range(4)]
            self.prime_seeds()
            self._loop()
        except Exception:
            sys.stderr.write("[worker %d] fatal:\n%s\n" % (self.wid, traceback.format_exc()))
            self.sh.bump(workers_died=1)   # surfaced in stats + exit code
        finally:
            try:
                self.flush_counters(force_periodic=True)
            except Exception:
                pass
            if self.bk:
                self.bk.stop()

    def _load_seeds(self):
        """Recursively list *.wlfz under each seed dir, skipping findings/ dirs
        (LazyPrograms: parsed when used)."""
        out = LazyPrograms()
        for top in self.seeds or []:
            for root, dirs, files in os.walk(top):
                dirs[:] = sorted(d for d in dirs if d != "findings")
                for fn in sorted(files):
                    if fn.endswith(".wlfz"):
                        out.append(os.path.join(root, fn))
        return out

    def my_seeds(self):
        """Indices of the seeds this worker primes the corpus with: its
        share of them among the primers, where a seed with an `x11` op
        goes to one with X11 when there is one."""
        n = len(self._seed_progs or ())
        if self.primers is None:
            return range(n) if self.wid == 0 else range(0)
        every = [w for w, _ in self.primers]
        if self.wid not in every:
            return range(0)
        xw = [w for w, x in self.primers if x]
        if not xw or len(xw) == len(every):
            return range(every.index(self.wid), n, len(every))
        mine = []
        for i in range(n):
            pool = xw if has_x11_op(self._seed_progs, i) else every
            if pool[i % len(pool)] == self.wid:
                mine.append(i)
        return mine

    def prime_seeds(self):
        """Run this worker's seeds and keep each in the corpus (unless it
        crashes or hangs), rebooting as the fuzzing loop does. When a
        persisted virgin map was loaded for the same build (skip_prime),
        skip executing the seeds and make their paths directly available
        in the parent pool."""
        if getattr(self, "skip_prime", False):
            if isinstance(self._seed_progs, LazyPrograms):
                for p in self._seed_progs.paths:
                    self._corpus.append(p)
                self._seed_progs = None
            return
        t0 = time.time()
        for i in self.my_seeds():
            if self.sh.stop.is_set() or time.time() >= self.run_until:
                break
            try:
                sp = self._seed_progs[i]
            except Exception:
                continue
            self.consider_seed(sp, i)
            self.flush_counters()
            if self.sh.stop.is_set() or time.time() >= self.run_until:
                break
            if self.bk is None or self.cases_since_start >= self.restart_n:
                self.boot()
            elif self.bk.needs_restart():
                self.bump(target_restarts=1)
                self.boot()
        if self.my_seeds():
            self.bump(prime_ms=int((time.time() - t0) * 1000))
        if not self.write_seed_copies and isinstance(self._seed_progs, LazyPrograms):
            for p in self._seed_progs.paths:
                self._corpus.append(p)
            self._seed_progs = None

    def consider_seed(self, prog, i):
        self.cases_since_start += 1
        bucketed, rc, state, status, results = self.exec_prog(prog)
        self.history.append(prog)
        self.bump(execs=1)
        if status or state in ("hang", "dead") or rc == 5:
            kind = self.handle_finding(prog, rc, state, status)
            self._boot_reason = "known_crash" if kind == "known" else "crash"
            self.boot()
            return   # a crashing/hanging seed is a finding, not corpus
        if bucketed is not None:
            n = self.novel(bucketed)
            if n:
                self.commit_cov(bucketed)
        if self.state_checks:
            self.check_state(prog, self._cp_viol, self._cp_state, self._cp_enum)
        if self.last_states:
            self.commit_states(self.last_states)
        # seeds are always kept, regardless of coverage novelty, with the
        # variant (if any) of the instance that found them
        if self.write_seed_copies:
            self.save_corpus(prog, "seed%d" % i, found=False,
                             died=getattr(self, "_last_died", None),
                             srv=getattr(self, "_last_srv", None))
        self._flush_ubsan_cross()

    def _loop(self):
        while not self.sh.stop.is_set() and time.time() < self.run_until:
            corpus = self.load_corpus()
            if corpus:
                # the seeds are only a fallback until the corpus has programs
                self._seed_progs = None
            corpus = corpus or self._seed_progs or []
            self.mut.corpus = corpus
            parent = None
            if self.rng.random() >= 0.08:
                parent = self.pick_parent(corpus)
            if parent is None:
                prog = self.mut.generate()
            else:
                prog = self.mut.mutate(parent)
            self.one_case(prog)
            self.flush_counters()
            if self.sh.stop.is_set() or time.time() >= self.run_until:
                break
            if self.bk is None or self.cases_since_start >= self.restart_n:
                self.boot()
            elif self.bk.needs_restart():
                self.bump(target_restarts=1)
                self.boot()

    def one_case(self, prog):
        self.cases_since_start += 1
        try:
            bucketed, rc, state, status, results = self.exec_prog(prog)
        except Exception:
            self.boot()
            return
        self.bump(execs=1)
        self.history.append(prog)   # full history of cases since this compositor start
        # mutator quality (skips/ops) is counted in exec_prog for every exec
        if rc == 2:
            self.bump(parse_errs=1)
        # crash / hang?
        if status or state in ("hang", "dead") or rc == 5:
            if state == "dead" and not status:
                # the compositor vanished without a classified status; still a finding
                status = status or {"kind": "signal", "stack_sig": "",
                                    "summary": "compositor died (no status)", "report": "",
                                    "log_tail": ""}
            kind = self.handle_finding(prog, rc, state, status)
            self._boot_reason = "known_crash" if kind == "known" else "crash"
            self.boot()
            return
        if rc == 2 or rc < 0 or rc in (3, 4):
            # the client rejected the program, crashed, or failed to connect:
            # what coverage there is came from the compositor alone, so it is
            # not the program's to keep
            return
        cp_viol, cp_state, cp_enum = self._cp_viol, self._cp_state, dict(self._cp_enum)
        boots = self._boots
        # coverage (and state) novelty with one-reproduction confirmation
        new = self.novel(bucketed) if bucketed is not None else 0
        st1 = self.last_states or set()
        snew = self.novel_states(st1) if st1 else set()
        if new or (snew and self.state_mode == "keep" and self.state_room()):
            self.confirm_and_keep(prog, bucketed, st1, snew, cov_cand=bool(new))
        elif snew:
            self.commit_states(snew)    # observe mode, or no room: count only
        # (not when the re-run ended this instance: the state is a new one's)
        if self.state_checks and self._boots == boots:
            self.check_state(prog, cp_viol, cp_state, cp_enum)
        self._flush_ubsan_cross()

    def check_state(self, prog, cp_viol, cp_state, cp_enum=None):
        """State violations after the case (clients gone) and at its
        checkpoint, less those already there after the previous case:
        a state left by an earlier case is not this one's finding."""
        post = self.bk.state_check("post", self.state_checks, ignore=self._state_prev)
        post_state = self.bk.last_state() if post else None
        prev, self._state_prev = self._state_prev, set(post)
        new = [(v, cp_state) for v in cp_viol if v not in prev] + \
            [(v, post_state) for v in post if v not in prev and v not in cp_viol]
        self.bump(state_violations=len(new))
        rebooted = False
        history = list(self.history)    # confirming one re-boots
        for v, st in new:
            ed = (cp_enum or {}).get(v)
            rebooted = bool(self.record_state(prog, v, st, history, enum_detail=ed)) or rebooted
        if rebooted:
            self.boot()

    def confirm_and_keep(self, prog, bucketed1, st1=frozenset(), snew1=frozenset(),
                         cov_cand=None):
        # re-run once; keep only bits (states) novel in BOTH runs. Retire
        # those bits, and all states seen in either run; a new bit only one
        # run had stays new until it missed FLAKY_MISSES re-runs (it may
        # depend on what earlier cases left on the instance, and a program
        # that reaches it reproducibly is still to be found)
        is_cov_cand = (bucketed1 is not None) if cov_cand is None else bool(cov_cand)
        ipc_suf = (None if getattr(self, "ipcsub", None) is None
                   else ("_ipcsub" if self.ipcsub else "_no_ipcsub"))
        inc = {"confirms": 1}
        if is_cov_cand:
            inc["cov_confirms"] = 1
        if ipc_suf:
            inc["confirms" + ipc_suf] = 1
            if is_cov_cand:
                inc["cov_confirms" + ipc_suf] = 1
        self.bump(**inc)
        self.bk.replay = True
        try:
            bucketed2, rc, state, status, _ = self.exec_prog(prog)
        except Exception:
            self.boot()
            return
        finally:
            self.bk.replay = False
        self.bump(execs=1)
        if status or state in ("hang", "dead") or rc == 5:
            if state == "dead" and not status:
                status = {"kind": "signal", "stack_sig": "",
                          "summary": "compositor died on reexec (no status)",
                          "report": "", "log_tail": ""}
            kind = self.handle_finding(prog, rc, state, status)
            self._boot_reason = "known_crash" if kind == "known" else "crash"
            self.boot()
            return
        repro_new = 0
        if bucketed1 is not None and bucketed2 is not None:
            # one read of the virgin map for both runs: another worker
            # retiring a bit between two reads would make it look flaky
            v = self.virgin_int()
            vb = int.from_bytes(bucketed1, "little") & v
            vb2 = int.from_bytes(bucketed2, "little") & v
            repro_new = vb & vb2
            flaky = vb ^ vb2
            retired = self.flaky_retire(flaky)
            gained = self.commit_cov((repro_new | retired).to_bytes(MAP_SIZE, "little"))
            if gained:
                self.bump(edges=gained)
            if flaky:
                fb = flaky.bit_count()
                finc = {"flaky_bits": fb, "flaky_retired": retired.bit_count()}
                if ipc_suf:
                    finc["flaky_bits" + ipc_suf] = fb
                self.bump(**finc)
        st2 = self.last_states or set()
        srepro = snew1 & self.novel_states(st2) if snew1 else set()
        if st1 or st2:
            self.commit_states(set(st1) | st2)
        if repro_new:
            kinc = {"confirm_kept": 1}
            if ipc_suf:
                kinc["confirm_kept" + ipc_suf] = 1
            if getattr(self, "ndebug_spec", None) is not None and getattr(self, "ndebug_cov", False):
                if (not hasattr(self.sh, "try_claim_ndebug_corpus_slot")
                        or self.sh.try_claim_ndebug_corpus_slot()):
                    self.save_corpus(prog, "ndcov")
                    kinc["ndebug_corpus_kept"] = 1
                    self.bump(**kinc)
                else:
                    self.bump(ndebug_corpus_capped=1)
            else:
                self.save_corpus(prog, "cov")
                if hasattr(self.sh, "record_corpus_add"):
                    self.sh.record_corpus_add(is_ndebug=False)
                kinc["normal_corpus_kept"] = 1
                self.bump(**kinc)
        elif srepro and self.state_mode == "keep" and self.state_room():
            self.save_corpus(prog, "state")
            if hasattr(self.sh, "record_corpus_add"):
                self.sh.record_corpus_add(is_ndebug=False)
            self.bump(state_kept=1)
        elif snew1 and not srepro and self.state_mode == "keep":
            self.bump(state_flaky=1)

    # --- cross-build replay (--build-mix) ---------------------------------

    @staticmethod
    def _cross_summary_line(cb, cb_status):
        if not cb:
            return ""
        parts = []
        for name in sorted(cb):
            r = cb[name]
            if r.get("error"):
                parts.append("%s: error (%s)" % (name, r["error"]))
            elif r.get("reproduced"):
                parts.append("%s: reproduced [%s]" % (name, r.get("status_kind") or "yes"))
            elif r.get("status_kind"):
                parts.append("%s: different [%s]" % (name, r["status_kind"]))
            else:
                parts.append("%s: ok" % name)
        return "cross_build: %s (%s)\n" % (cb_status or "?", ", ".join(parts))

    def _cross_spec_for(self, other, finding_spec):
        """TargetSpec on another build-mix slot matching this worker's sub-build
        (x11/ndebug when available) and the finding's variant and txn_timeout."""
        if getattr(self, "ndebug_spec", None) is not None and other.get("ndebug_spec"):
            raw = other["ndebug_spec"]
        elif getattr(self, "x11_spec", None) is not None and other.get("x11_spec"):
            raw = other["x11_spec"]
        else:
            raw = other["spec"]
        sp = TargetSpec.from_json(raw)
        if finding_spec.variant != sp.variant:
            sp = sp.with_variant(finding_spec.variant)
        if finding_spec.txn_timeout != sp.txn_timeout:
            sp = sp.with_txn_timeout(finding_spec.txn_timeout)
        r = sp.renderer
        lbl = "%s:%s%s" % (other["name"], sp.build, "+" + r if r else "")
        return sp, lbl

    def _cross_replay(self, mode, progs, target_sig, finding_spec,
                      own_status=None, ubsan_site=None):
        """Replay a newly confirmed finding once on every other build in
        --build-mix and record all builds' results. Stops self.bk first so a
        worker never runs two compositors (or uinput sets) at once."""
        if not self.cross_builds or not self.build_name or len(self.cross_builds) < 2:
            return None, None
        if self.bk is not None:
            try:
                self.bk.stop()
            except Exception:
                pass
            self.bk = None
            self._fuzz_boot = False

        own_st = own_status or {}
        results = {
            self.build_name: {
                "build": self.build,
                "build_label": self.build_label(),
                "reproduced": True,
                "matched_sig": True,
                "status_kind": "ubsan" if mode == "ubsan" else (own_st.get("kind") or mode),
                "stack_sig": (ubsan_site.get("stack_sig") if ubsan_site
                              else (own_st.get("stack_sig") or target_sig)),
                "summary": (ubsan_site.get("summary") if ubsan_site
                            else (own_st.get("summary") or "")),
            }
        }
        paths = []
        for i, p in enumerate(progs or ()):
            pp = os.path.join(self.work, "xrep%03d.wlfz" % i)
            with open(pp, "w") as f:
                f.write(p.serialize())
            paths.append(pp)
        rp = os.path.join(self.work, "xrep.jsonl")
        checks = self.state_checks or "all"

        for other in self.cross_builds:
            oname = other["name"]
            if oname == self.build_name:
                continue
            sp, olbl = self._cross_spec_for(other, finding_spec)
            entry = {
                "build": sp.build,
                "build_label": olbl,
                "reproduced": False,
                "matched_sig": False,
                "status_kind": None,
                "stack_sig": None,
                "summary": None,
            }
            bk = None
            try:
                bk = make_backend(
                    sp.build, self.wid, False, self.mock,
                    seed=self.rng.randrange(1 << 30),
                    ubsan_halt=(False if mode == "ubsan" else not self.ubsan_nonfatal),
                    spec=sp,
                    **({"detect_leaks": True} if mode == "leak" else {}),
                )
                if mode == "boot":
                    try:
                        bk.start()
                    except BootCrash as exc:
                        st = dict(exc.status or {})
                        osig = "boot|" + (st.get("stack_sig") or st.get("summary") or "nosig")
                        entry["status_kind"] = "boot"
                        entry["stack_sig"] = osig
                        entry["summary"] = st.get("summary") or "boot crash"
                        entry["matched_sig"] = (osig == target_sig)
                        entry["reproduced"] = True
                else:
                    bk.start()
                    seen = set()
                    def _xcp(_i, _bk=bk, _seen=seen):
                        _seen.update(_bk.state_check("checkpoint", checks))
                        return _bk.checkpoint_cmd()
                    cb = _xcp if mode == "state" else None
                    nx = sum(1 for p in (progs or ()) if any(l.kind == "xfercheck" for l in p.lines))
                    timeout = 12 + len(paths) // 4 + 3 * nx
                    rc, res = bk.run_client(paths, rp, timeout=timeout,
                                            on_checkpoint=cb, env=self.replay_env)
                    if mode == "state":
                        seen.update(self.lock_violations(res))
                        seen.update(bk.client_state_check(res, checks))
                    state = bk.settle()
                    st = bk.status()
                    if mode == "ubsan":
                        sites = list(bk.ubsan_scan() or []) + list(bk.ubsan_scan(final=True) or [])
                        want_k = (ubsan_site or {}).get("key")
                        want_loc = (ubsan_site or {}).get("loc")
                        want_type = (ubsan_site or {}).get("type")
                        want_sig = (ubsan_site or {}).get("stack_sig")
                        def _norm_file(loc):
                            if not loc:
                                return ""
                            f = loc.split(":", 1)[0]
                            return re.sub(r"^src-[^/]+/sway-src/", "", f)
                        want_file = _norm_file(want_loc)
                        matched = next((s for s in sites
                                        if (want_k and s.get("key") == want_k)
                                        or (want_loc and s.get("loc") == want_loc
                                            and s.get("type") == want_type)
                                        or (want_file and s.get("type") == want_type
                                            and _norm_file(s.get("loc")) == want_file
                                            and (not want_sig or s.get("stack_sig") == want_sig))), None)
                        if matched is not None:
                            entry["reproduced"] = True
                            entry["matched_sig"] = True
                            entry["status_kind"] = "ubsan"
                            entry["stack_sig"] = matched.get("stack_sig")
                            entry["summary"] = matched.get("summary")
                        elif st:
                            entry["status_kind"] = st.get("kind")
                            entry["stack_sig"] = st.get("stack_sig")
                            entry["summary"] = st.get("summary")
                    elif mode == "hang":
                        hung = (state == "hang" or rc == 5)
                        osig = hang_stack_sig(st) if st else ""
                        if st:
                            entry["status_kind"] = st.get("kind") or ("hang" if hung else None)
                            entry["stack_sig"] = osig or st.get("stack_sig")
                            entry["summary"] = st.get("summary")
                        elif hung:
                            entry["status_kind"] = "hang"
                        entry["matched_sig"] = bool(hung and (not target_sig or osig == target_sig))
                        entry["reproduced"] = entry["matched_sig"]
                    elif mode == "state":
                        if not st and state == "ok":
                            seen.update(bk.state_check("post", checks))
                        want_v = target_sig[len("state|"):] if target_sig.startswith("state|") else target_sig
                        if not st and state == "ok" and want_v in seen:
                            entry["reproduced"] = True
                            entry["matched_sig"] = True
                            entry["status_kind"] = "state"
                            entry["stack_sig"] = target_sig
                            entry["summary"] = want_v
                        elif st:
                            entry["status_kind"] = st.get("kind")
                            entry["stack_sig"] = st.get("stack_sig")
                            entry["summary"] = st.get("summary")
                    elif mode in ("exit", "leak"):
                        if not st and state == "ok":
                            ex = bk.stop(collect_exit=True)
                            bk = None
                            if ex:
                                osig = (mode + "|") + (ex.get("stack_sig") or ex.get("summary") or "")
                                entry["status_kind"] = mode
                                entry["stack_sig"] = osig
                                entry["summary"] = ex.get("summary")
                                entry["matched_sig"] = (osig == target_sig)
                                entry["reproduced"] = entry["matched_sig"]
                        elif st:
                            entry["status_kind"] = st.get("kind")
                            entry["stack_sig"] = st.get("stack_sig")
                            entry["summary"] = st.get("summary")
                    else:
                        if st:
                            osig = st.get("stack_sig") or ""
                            entry["status_kind"] = st.get("kind")
                            entry["stack_sig"] = osig
                            entry["summary"] = st.get("summary")
                            entry["matched_sig"] = (not target_sig or osig == target_sig)
                            entry["reproduced"] = entry["matched_sig"]
            except Exception as e:
                entry["error"] = "%s: %s" % (type(e).__name__, str(e)[:120])
            finally:
                if bk is not None:
                    try:
                        bk.stop()
                    except Exception:
                        pass
            results[oname] = entry

        repro_names = [n for n, r in results.items() if r.get("reproduced")]
        if len(repro_names) == len(results):
            cb_status = "both" if len(results) == 2 else "all"
        elif len(repro_names) == 1:
            cb_status = "only:" + repro_names[0]
        else:
            cb_status = "partial:" + ",".join(sorted(repro_names))
        self.sh.bump(
            cross_replays=1,
            **({"cross_repro_same": 1} if cb_status in ("both", "all") else {"cross_repro_diff": 1}),
        )
        return results, cb_status

    def _flush_ubsan_cross(self):
        """Replay any newly discovered UBSan sites on the other build(s) in
        --build-mix, then reboot the fuzzing instance cleanly."""
        pending = getattr(self, "_pending_ubsan_cross", None)
        if not pending:
            return
        self._pending_ubsan_cross = []
        did = False
        for d, site, orig_progs, spec in pending:
            cb, cb_status = self._cross_replay("ubsan", orig_progs, site.get("key") or "",
                                               spec, ubsan_site=site)
            if cb is None:
                continue
            did = True
            with bucket_lock(d):
                sj = os.path.join(d, "site.json")
                try:
                    j = json.load(open(sj))
                    j["cross_build"] = cb
                    j["cross_build_status"] = cb_status
                    atomic_json(sj, j, indent=2)
                except (OSError, ValueError):
                    pass
                rt = os.path.join(d, "report.txt")
                try:
                    old = open(rt).read()
                    with open(rt, "w") as f:
                        f.write(self._cross_summary_line(cb, cb_status) + old)
                except OSError:
                    pass
        if did and not self.sh.stop.is_set():
            self.boot()

    # --- findings (crashes + hangs) ---------------------------------------

    def count_build_hit(self, key, kind):
        """One more occurrence of bucket `key`, as a `kind` finding, on this
        worker's build (hits_by_build.json; caller holds vlock). The kind
        tells a build that asserts from one that crashes on in the same
        frames: one bucket (same stack_sig), kind assert on the asserting
        build and asan on the NDEBUG one."""
        bh = getattr(self.sh, "build_hits", None)
        if bh is not None:
            k = (key, self.build_label(), kind or "")
            bh[k] = bh.get(k, 0) + 1

    def handle_finding(self, prog, rc, state, status):
        self._last_finding_known = False
        is_hang = (state == "hang") or (rc == 5) or (status and status.get("kind") == "hang")
        if is_hang and not (status and status.get("kind") not in ("hang", None)):
            self.record_hang(prog, status)
            return "known" if self._last_finding_known else "new"
        if not status:
            return None
        self.record_crash(prog, status)
        return "known" if self._last_finding_known else "new"

    def record_hang(self, prog, status=None):
        """A hang is bucketed by where the compositor is stuck: its status
        stack_sig (harness hang capture), deduped like crashes. Without a
        usable stack (client timeout with the compositor still answering,
        no gdb, a busy compositor), count it in stats + client_timeouts.json
        instead of creating a per-program bucket and cold-booting twice."""
        os.makedirs(self.hang_dir, exist_ok=True)
        sig = hang_stack_sig(status)
        if not sig:
            self.sh.bump(client_timeouts=1)
            ts = getattr(self.sh, "timeout_sigs", None)
            if ts is not None:
                k = timeout_sig(prog)
                with self.sh.vlock:
                    ts[k] = ts.get(k, 0) + 1
            return
        psha = prog_sha(prog)
        key = hang_key(sig)
        with self.sh.vlock:
            self.sh.hits[key] = self.sh.hits.get(key, 0) + 1
            self.count_build_hit(key, "hang")
            st = self.sh.seen_sigs.get(key)
            if st == "confirmed":
                self._last_finding_known = True
                return
            attempts = (st or 0)
            if attempts >= 3:
                return
            self.sh.seen_sigs[key] = attempts + 1
            first_time = (attempts == 0)
        if first_time:
            self.sh.bump(hangs=1)
        d = os.path.join(self.hang_dir, key)
        history = list(self.history)
        status = status or {}
        spec = self.spec()      # the variant the hang happened on
        bl = self.build_label()

        def write_meta(progs, confirmed, confirm_status=None, cross_build=None, cross_build_status=None):
            with bucket_lock(d):
                if not confirmed and self.sh.seen_sigs.get(key) == "confirmed":
                    return      # another worker's confirmed finding stands
                self._write_programs(d, progs)
                repro = {"kind": "hang", "build": self.build, "confirmed": confirmed,
                         "target_spec": json.loads(spec.to_json()), "variant": spec.variant,
                         "ubsan_nonfatal": bool(self.ubsan_nonfatal),
                         "state_checkpoints": bool(self.replay_env),
                         "programs": ["programs/%03d.wlfz" % i for i in range(len(progs))],
                         "stack_sig": sig or "", "bucket_key": "stack" if sig else "program",
                         "program_sha": psha,
                         "summary": status.get("summary") or
                         "client timed out; compositor still answering",
                         "hang": status.get("hang")}
                if self.build_name:
                    repro["build_name"] = self.build_name
                    repro["build_label"] = bl
                if cross_build is not None:
                    repro["cross_build"] = cross_build
                    repro["cross_build_status"] = cross_build_status
                if confirm_status is not None:
                    repro["confirm_stack_sig"] = confirm_status.get("stack_sig")
                if spec.txn_timeout is not None:
                    repro["txn_timeout"] = spec.txn_timeout
                if spec.renderer is not None:
                    repro["renderer"] = spec.renderer
                with open(os.path.join(d, "repro.json"), "w") as f:
                    json.dump(repro, f, indent=2)
                stacks = status.get("hang_stacks") or ""
                hs = os.path.join(d, "hang-stacks.txt")
                if stacks:
                    with open(hs, "w") as f:
                        f.write(stacks)
                elif os.path.exists(hs):
                    os.remove(hs)       # an earlier write's
                hang = status.get("hang") or {}
                bline = ("build: %s\n" % bl) if self.build_name else ""
                cbline = self._cross_summary_line(cross_build, cross_build_status)
                with open(os.path.join(d, "report.txt"), "w") as f:
                    f.write("stack_sig: %s\n%s%skind: hang\nconfirmed: %s\nhang type: %s  "
                            "cpu: %s  samples: %s  source: %s\n\n--- hot path ---\n%s\n"
                            "\n--- stacks ---\n%s\n\n%s\n--- log tail ---\n%s\n" % (
                                sig or "(none: bucketed by program %s)" % psha, bline, cbline, confirmed,
                                hang.get("type"), hang.get("cpu"), hang.get("samples"),
                                hang.get("source"), "\n".join(hang.get("frames") or []),
                                stacks, status.get("report", ""), status.get("log_tail", "")))
                self._write_run_sh(d, len(progs), spec)
                self._write_variant(d, spec.variant)

        # persist the context immediately; then confirm with one cold re-run
        # of the case alone, the same way crashes are confirmed.
        write_meta(history[-self.last_k:] or [prog], False)
        confirmed, st2 = self.hangs_alone(prog)
        if sig and confirmed:
            confirmed = hang_stack_sig(st2) == sig
        if sig and confirmed:
            with self.sh.vlock:
                self.sh.seen_sigs[key] = "confirmed"
        if confirmed:
            cb, cb_status = self._cross_replay("hang", [prog], sig, spec, own_status=st2 or status)
            write_meta([prog], True, st2, cross_build=cb, cross_build_status=cb_status)
        elif st2 is not None:
            write_meta(history[-self.last_k:] or [prog], False, st2)

    def hangs_alone(self, prog):
        """Cold-boot re-run: does this program alone hang/timeout again?
        Returns (hung, status of the re-run or None)."""
        try:
            self.boot(calibrate=False)
            pp = os.path.join(self.work, "hang.wlfz")
            with open(pp, "w") as f:
                f.write(prog.serialize())
            rc, _ = self.bk.run_client([pp], os.path.join(self.work, "hang.jsonl"), timeout=12,
                                       env=self.replay_env)
            state = self.bk.settle()
            status = self.bk.status() if state != "ok" else None
        except Exception:
            return False, None
        return state == "hang" or rc == 5, status

    def record_state(self, prog, violation, snap, history=None, enum_detail=None):
        """A state violation as a finding under state/, bucketed, confirmed
        and minimized like a crash. Returns True if instances were re-run
        (the fuzzing instance is gone)."""
        sig = "state|" + violation
        extra = ""
        enum_meta = None
        if violation.startswith("enum:") and isinstance(enum_detail, dict):
            surfaced = enum_surfaced(snap, enum_detail)
            enum_meta = dict(enum_detail)
            enum_meta["surfaced"] = surfaced
            extra = (
                "invalid enum accepted without disconnect:\n"
                "  request: %s.%s.%s\n"
                "  value: %s (bound version %s, op %s)\n"
                "  surfaced in IPC: %s\n\n"
                % (enum_meta.get("iface"), enum_meta.get("request"), enum_meta.get("arg"),
                   enum_meta.get("value"), enum_meta.get("version"), enum_meta.get("op_index"),
                   ", ".join(surfaced) if surfaced else "no")
            )
        report = "state violation: %s\n\n%sstate (GET_TREE, GET_WORKSPACES, GET_SEATS):\n%s\n" % (
            violation, extra, json.dumps(snap, indent=1, sort_keys=True)[:1 << 20])
        st = {"kind": "state", "stack_sig": sig, "summary": violation,
              "report": report, "log_tail": ""}
        if enum_meta is not None:
            st["enum"] = enum_meta
        return self.record_crash(prog, st, history=history)

    def record_boot_crash(self, exc):
        """A compositor crash during startup (BootCrash): record under
        crashes/<sha1("boot|"+stack_sig)> with config, variant and log, and
        bump boot_crashes."""
        st = dict(exc.status or {})
        raw_sig = st.get("stack_sig") or st.get("summary") or "nosig"
        sig = "boot|" + raw_sig
        sig_hash = sig_hash_of(sig)
        self.sh.bump(boot_crashes=1)
        with self.sh.vlock:
            self.sh.hits[sig_hash] = self.sh.hits.get(sig_hash, 0) + 1
            self.count_build_hit(sig_hash, "boot")
            if self.sh.seen_sigs.get(sig_hash) == "confirmed":
                return
            self.sh.seen_sigs[sig_hash] = "confirmed"
        self.sh.bump(crashes=1)
        os.makedirs(self.crash_dir, exist_ok=True)
        d = os.path.join(self.crash_dir, sig_hash)
        spec = self.spec()
        bl = self.build_label()
        summary = "at boot: %s" % st.get("summary", "crash")
        cb, cb_status = self._cross_replay("boot", [], sig, spec, own_status=st)
        with bucket_lock(d):
            repro = {
                "kind": "boot", "build": self.build,
                "target_spec": json.loads(spec.to_json()), "variant": spec.variant,
                "stack_sig": sig, "summary": summary[:500],
                "confirmed": True, "minimized": False,
                "programs": [], "orig_programs": [],
                "ubsan_nonfatal": bool(self.ubsan_nonfatal),
                "exit_code": st.get("exit_code"), "signal": st.get("signal"),
            }
            if self.build_name:
                repro["build_name"] = self.build_name
                repro["build_label"] = bl
            if cb is not None:
                repro["cross_build"] = cb
                repro["cross_build_status"] = cb_status
            if spec.txn_timeout is not None:
                repro["txn_timeout"] = spec.txn_timeout
            if spec.renderer is not None:
                repro["renderer"] = spec.renderer
            with open(os.path.join(d, "repro.json"), "w") as f:
                json.dump(repro, f, indent=2)
            bline = ("build: %s\n" % bl) if self.build_name else ""
            cbline = self._cross_summary_line(cb, cb_status)
            with open(os.path.join(d, "report.txt"), "w") as f:
                f.write("stack_sig: %s\n%s%skind: boot\nconfirmed: True minimized: False\n\n%s\n"
                        "\n--- log tail ---\n%s\n" % (
                            sig, bline, cbline, st.get("report", ""), st.get("log_tail", "") or exc.log_tail))
            if exc.config:
                with open(os.path.join(d, "config"), "w") as f:
                    f.write(exc.config)
            if exc.log_tail:
                with open(os.path.join(d, "boot.log"), "w") as f:
                    f.write(exc.log_tail)
            self._write_variant(d, spec.variant)
            flag = " --ubsan-nonfatal" if getattr(self, "ubsan_nonfatal", False) else ""
            sh = ("#!/bin/bash\n# Reproduce boot crash via the harness.\n"
                  "cd \"$(dirname \"$0\")\"\n"
                  "exec python3 %s %s%s\n" % (
                      LAUNCH_PY, " ".join(shlex.quote(a) for a in spec.cli_args()), flag))
            p = os.path.join(d, "run.sh")
            with open(p, "w") as f:
                f.write(sh)
            os.chmod(p, 0o755)

    def record_exit(self, history, status):
        """An ASan or LeakSanitizer report written while the compositor exited
        on a restart. Confirmed on a cold boot with the last programs, then
        with all of them; never minimized here (every trial replays the
        history)."""
        if not history:
            return
        st = dict(status)
        if status.get("kind") == "leak":
            st["kind"] = "leak"
            st["stack_sig"] = "leak|" + (status.get("stack_sig") or status.get("summary") or "")
            st["summary"] = "leak: %s" % status.get("summary")
            self.sh.bump(lsan_leaks=1)
        else:
            st["kind"] = "exit"
            # no stack: the summary, as sig_hash_of does for crashes
            st["stack_sig"] = "exit|" + (status.get("stack_sig") or status.get("summary") or "")
            st["summary"] = "at exit: %s" % status.get("summary")
        self.record_crash(history[-1], st, history=history, minimize=False)

    def record_crash(self, prog, status, history=None, minimize=True):
        kind = status.get("kind")
        sig = status.get("stack_sig") or ""
        sig_hash = sig_hash_of(sig, status.get("summary", "nosig"),
                               uaf_key=status.get("uaf_key"))
        # dedupe by stack_sig. A *confirmed* sig is final. An *unconfirmed* sig
        # gets up to 3 confirmation attempts (3rd replays full orig/ history);
        # later hits still refresh the latest unconfirmed context without
        # burning more confirmation boots.
        with self.sh.vlock:
            hits = self.sh.hits.get(sig_hash, 0) + 1
            self.sh.hits[sig_hash] = hits  # every occurrence
            self.count_build_hit(sig_hash, kind)
            st = self.sh.seen_sigs.get(sig_hash)
            if st == "confirmed":
                self._last_finding_known = True
                return
            attempts = (st or 0)
            do_confirm = attempts < 3
            if do_confirm:
                self.sh.seen_sigs[sig_hash] = attempts + 1
            first_time = (attempts == 0)
            # after 3 misses, refresh latest context on hits <= 10 and powers of 2
            keep_latest = (not do_confirm) and (hits <= 10 or (hits & (hits - 1)) == 0)
        if not do_confirm and not keep_latest:
            return
        if first_time:
            self.sh.bump(**{"state" if kind == "state" else "crashes": 1})
        cdir = self.state_dir if kind == "state" else self.crash_dir
        os.makedirs(cdir, exist_ok=True)
        d = os.path.join(cdir, sig_hash)
        history = list(self.history if history is None else history)
        target = sig
        # keep the original, un-minimized context (full history since the compositor
        # start, crashing case last) under orig/ before anything is reduced
        orig = history or [prog]
        orig_names = ["orig/%03d.wlfz" % i for i in range(len(orig))]
        spec = self.spec()      # the variant the crash happened on
        bl = self.build_label()

        def write_meta(progs, confirmed, minimized=False, cross_build=None, cross_build_status=None):
            with bucket_lock(d):
                if not confirmed and self.sh.seen_sigs.get(sig_hash) == "confirmed":
                    return      # another worker's confirmed finding stands
                self._write_programs(d, orig, sub="orig")
                self._write_programs(d, progs)
                repro = {
                    "kind": status.get("kind"), "build": self.build,
                    "target_spec": json.loads(spec.to_json()), "variant": spec.variant,
                    "stack_sig": sig, "summary": status.get("summary", ""),
                    "confirmed": confirmed, "minimized": minimized,
                    "programs": ["programs/%03d.wlfz" % i for i in range(len(progs))],
                    "orig_programs": orig_names,
                    "ubsan_nonfatal": bool(self.ubsan_nonfatal),
                    "state_checkpoints": bool(self.replay_env),
                    "exit_code": status.get("exit_code"), "signal": status.get("signal"),
                }
                if self.build_name:
                    repro["build_name"] = self.build_name
                    repro["build_label"] = bl
                if cross_build is not None:
                    repro["cross_build"] = cross_build
                    repro["cross_build_status"] = cross_build_status
                if kind == "state":
                    repro["state_checks"] = self.state_checks or "all"
                if spec.txn_timeout is not None:
                    repro["txn_timeout"] = spec.txn_timeout
                if spec.renderer is not None:
                    repro["renderer"] = spec.renderer
                if status.get("enum") is not None:
                    repro["enum"] = status["enum"]
                for uk in ("freed_sig", "alloc_sig", "uaf_key"):
                    if status.get(uk):
                        repro[uk] = status[uk]
                with open(os.path.join(d, "repro.json"), "w") as f:
                    json.dump(repro, f, indent=2)
                bline = ("build: %s\n" % bl) if self.build_name else ""
                cbline = self._cross_summary_line(cross_build, cross_build_status)
                with open(os.path.join(d, "report.txt"), "w") as f:
                    f.write("stack_sig: %s\n%s%skind: %s\nconfirmed: %s minimized: %s\n\n%s\n"
                            "\n--- log tail ---\n%s\n" % (
                                sig, bline, cbline, status.get("kind"), confirmed, minimized,
                                status.get("report", ""), status.get("log_tail", "")))
                self._write_run_sh(d, len(progs), spec, kind=kind)
                self._write_variant(d, spec.variant)

        # 1) Persist IMMEDIATELY on detection so a late/killed worker never
        #    loses the finding (full history since compositor start, in order).
        write_meta(history or [prog], confirmed=False)
        if not do_confirm:
            return False  # updated latest context without rebooting
        # 2) Confirm on a cold boot (case alone, then last-K; 3rd attempt
        #    also replays full orig/ history), then minimize.
        repro_progs = self.confirm(prog, history, target, full_history=(attempts >= 2))
        if repro_progs is None:
            return True   # unconfirmed; step-1 artifact (full ordered history) stands
        with self.sh.vlock:
            self.sh.seen_sigs[sig_hash] = "confirmed"
        cmode = target.split("|", 1)[0] if target.startswith(("state|", "exit|", "leak|")) else "crash"
        if not minimize:
            cb, cb_status = self._cross_replay(cmode, repro_progs, target, spec, own_status=status)
            write_meta(repro_progs, confirmed=True, cross_build=cb, cross_build_status=cb_status)
            return True
        budget = min(180.0, max(20.0, (self.run_until - time.time())))
        try:
            minimized = self.minimize_programs(repro_progs, target,
                                               deadline=time.time() + budget)
        except Exception:
            minimized = repro_progs
        # verify the minimized set still reproduces; else fall back
        if not minimized or not self.reproduces(minimized, target):
            minimized = repro_progs
        cb, cb_status = self._cross_replay(cmode, minimized, target, spec, own_status=status)
        write_meta(minimized, confirmed=True, minimized=True,
                   cross_build=cb, cross_build_status=cb_status)
        return True

    def _write_programs(self, d, progs, sub="programs"):
        pd = os.path.join(d, sub)
        if os.path.isdir(pd):
            for fn in os.listdir(pd):          # clear stale files first
                if fn.endswith(".wlfz"):
                    os.remove(os.path.join(pd, fn))
        os.makedirs(pd, exist_ok=True)
        for i, p in enumerate(progs):
            with open(os.path.join(pd, "%03d.wlfz" % i), "w") as f:
                f.write(p.serialize())

    def _write_variant(self, d, variant):
        """variant.txt: what the instance variant changed (target's text)."""
        p = os.path.join(d, "variant.txt")
        if not variant:
            if os.path.exists(p):
                os.remove(p)
            return
        fn = getattr(current_spec().module(), "variant_text", None)
        try:
            with open(p, "w") as f:
                f.write(fn(variant) if fn else variant + "\n")
        except Exception:
            pass

    def _write_run_sh(self, d, nprogs, spec=None, kind=None):
        spec = spec or self.spec()
        progs = " ".join("programs/%03d.wlfz" % i for i in range(nprogs))
        flag = " --ubsan-nonfatal" if getattr(self, "ubsan_nonfatal", False) else ""
        # the client's state checkpoints (GET_TREE) ran, so replay them too
        env = "".join("%s=%s " % (k, shlex.quote(v))
                      for k, v in (getattr(self, "replay_env", None) or {}).items())
        if kind == "state":
            flag += " --state-checks %s" % shlex.quote(self.state_checks or "all")
        elif kind == "exit":
            flag += " --exit-report"
        elif kind == "leak":
            flag += " --exit-report"
            env = "WLFZ_LSAN=1 " + env
        sh = ("#!/bin/bash\n# Reproduce via the harness. Run from this crash dir.\n"
              "cd \"$(dirname \"$0\")\"\n"
              "%sexec python3 %s %s%s --json repro_out.json %s\n" % (
                  env and "export " + env.strip() + "\n", REPRO_PY,
                  " ".join(shlex.quote(a) for a in spec.cli_args()), flag, progs))
        p = os.path.join(d, "run.sh")
        with open(p, "w") as f:
            f.write(sh)
        os.chmod(p, 0o755)

    # confirm on a cold boot: case alone, then last-K history; 3rd attempt
    # (and exit reports) also replays full orig/ history since boot
    def confirm(self, prog, history, target_sig, full_history=False):
        if prog is not None and self.reproduces([prog], target_sig):
            return [prog]
        lastk = history[-self.last_k:]
        if lastk and self.reproduces(lastk, target_sig):
            return lastk
        if (full_history or target_sig.startswith(("exit|", "leak|"))) and len(history) > len(lastk) and \
                self.reproduces(history, target_sig):
            return history
        return None

    def reproduces(self, progs, target_sig, deadline=None):
        """Boot a fresh instance, run progs in order, check crash matches sig."""
        if deadline is not None and time.time() > deadline:
            raise _Deadline()
        # a state violation (state|V) is seen at a checkpoint or after the
        # programs; an exit/leak report (exit|SIG, leak|SIG) when stopped
        mode = target_sig.split("|", 1)[0] if target_sig.startswith(("state|", "exit|", "leak|")) \
            else "crash"
        checks = self.state_checks or "all"
        seen = set()
        try:
            self.boot(calibrate=False, detect_leaks=(mode == "leak"))
            paths = []
            for i, p in enumerate(progs):
                pp = os.path.join(self.work, "rep%03d.wlfz" % i)
                with open(pp, "w") as f:
                    f.write(p.serialize())
                paths.append(pp)
            rp = os.path.join(self.work, "rep.jsonl")
            def _rep_cp(_i):
                seen.update(self.bk.state_check("checkpoint", checks))
                return self.bk.checkpoint_cmd()
            cb = _rep_cp if mode == "state" else None
            # a program with `xfercheck` may take 3 s more (its checks)
            nx = sum(1 for p in progs if any(l.kind == "xfercheck" for l in p.lines))
            rc, res = self.bk.run_client(paths, rp, timeout=12 + len(paths) // 4 + 3 * nx,
                                         on_checkpoint=cb, env=self.replay_env)
            if mode == "state":
                seen.update(self.lock_violations(res))
                seen.update(self.bk.client_state_check(res, checks))
            state = self.bk.settle()
            status = self.bk.status()
            if mode == "state" and not status and state == "ok":
                seen.update(self.bk.state_check("post", checks))
            if mode in ("exit", "leak") and not status and state == "ok":
                ex = self.bk.stop(collect_exit=True)
                return bool(ex) and (mode + "|") + (ex.get("stack_sig") or ex.get("summary") or "") \
                    == target_sig
        except Exception:
            return False
        if mode == "state":
            return not status and state == "ok" and target_sig[len("state|"):] in seen
        if mode in ("exit", "leak"):
            return False
        if not status:
            return False
        if not target_sig:
            return True
        return status.get("stack_sig", "") == target_sig

    def minimize_programs(self, progs, target_sig, deadline=None):
        try:
            reduced = ddmin(progs, lambda ss: bool(ss) and
                            self.reproduces(ss, target_sig, deadline), {})
            out = []
            for p in reduced:
                out.append(self.minimize_lines(p, reduced, target_sig, deadline))
            return out
        except _Deadline:
            sys.stderr.write("[worker %d] minimize hit deadline; using partial\n" % self.wid)
            return progs

    def minimize_lines(self, prog, siblings, target_sig, deadline=None):
        op_idx = [i for i, l in enumerate(prog.lines) if l.is_op]
        ops = [prog.lines[i] for i in op_idx]
        pos = siblings.index(prog)

        def pred(keep_ops):
            np = Program()
            np.lines = [l.copy() for l in keep_ops]
            seq = list(siblings)
            seq[pos] = np
            return self.reproduces(seq, target_sig, deadline)

        kept = ddmin(ops, lambda ks: bool(ks) and pred(ks), {})
        res = Program()
        res.lines = [Line(None, [], raw="# wlfz v1 (minimized)")] + [l.copy() for l in kept]
        return res


# =========================================================================
# run subcommand
# =========================================================================

def cmd_run(args):
    workers = args.workers
    if workers > HARD_MAX_WORKERS:
        sys.stderr.write("[engine] refusing %d workers (> hard cap %d); aborting.\n"
                         % (workers, HARD_MAX_WORKERS))
        sys.exit(2)
    ma = mem_available()
    if ma is not None and ma < MEM_WARN_BYTES:
        sys.stderr.write("[engine] WARNING: MemAvailable %.2f GiB < 1 GiB\n" % (ma / 2 ** 30))
    # choose + record which backend/model will actually run (no silent mock)
    global BACKEND_KIND
    BACKEND_KIND = backend_kind(args.build, args.mock)
    load_model(args.mock)   # raises if protocols.json missing on a real run
    built_for = current_spec().client_target() if BACKEND_KIND == "real" else None
    if built_for and built_for != current_spec().target:
        sys.stderr.write("[engine] %s was built for target %r, not %r "
                         "(make -C client TARGET=%s)\n" % (current_spec().client, built_for,
                                                           current_spec().target,
                                                           current_spec().target))
        sys.exit(2)
    sys.stderr.write("[engine] backend=%s target=%s renderer=%s model=%s workers=%d\n"
                     % (BACKEND_KIND, current_spec().label(), current_spec().renderer_name(),
                        MODEL_SOURCE, workers))
    if args.seeds is None:
        args.seeds = [SEEDS]
        tseeds = os.path.join(REPO, "targets", current_spec().target, "seeds")
        if os.path.isdir(tseeds):
            args.seeds.append(tseeds)
        xseeds = getattr(targets.load(current_spec().target), "X11_SEEDS", None)
        if xseeds and os.path.isdir(xseeds) and (x11_enabled() or args.x11_workers):
            args.seeds.append(xseeds)
    out = args.out
    os.makedirs(os.path.join(out, "corpus"), exist_ok=True)
    os.makedirs(os.path.join(out, "crashes"), exist_ok=True)
    os.makedirs(os.path.join(out, "hangs"), exist_ok=True)
    if args.ubsan_nonfatal:
        os.makedirs(os.path.join(out, "ubsan"), exist_ok=True)
    if args.rng_seed is None:
        args.rng_seed = int.from_bytes(os.urandom(4), "little") & 0x7fffffff
    if args.state_checks != "none":
        fn = getattr(targets.load(current_spec().target), "state_check_names", None)
        try:
            if fn:
                fn(args.state_checks)
        except ValueError as e:
            sys.stderr.write("[engine] --state-checks: %s\n" % e)
            sys.exit(2)
    if args.state_feedback != "off" and state_hooks(BACKEND_KIND == "mock")[0] is None:
        sys.stderr.write("[engine] target %r has no state features (state_features)\n"
                         % current_spec().target)
        sys.exit(2)
    if args.state_feedback_workers is not None and not (
            args.state_feedback != "off" and 0 <= args.state_feedback_workers <= workers):
        sys.stderr.write("[engine] --state-feedback-workers needs --state-feedback != off "
                         "and 0..%d\n" % workers)
        sys.exit(2)
    if args.config_variant_workers is not None and not (
            args.config_variants and 0 <= args.config_variant_workers <= workers):
        sys.stderr.write("[engine] --config-variant-workers needs --config-variants "
                         "and 0..%d\n" % workers)
        sys.exit(2)
    if args.build_shares and not args.build_mix:
        sys.stderr.write("[engine] --build-shares requires --build-mix\n")
        sys.exit(2)
    ipcsub_env = getattr(current_spec().module(), "IPCSUB_ENV", None)
    if args.ipcsub_workers is not None:
        if not ipcsub_env:
            sys.stderr.write("[engine] target %r does not support --ipcsub-workers\n"
                             % current_spec().target)
            sys.exit(2)
        if not (0 <= args.ipcsub_workers <= workers):
            sys.stderr.write("[engine] --ipcsub-workers needs 0..%d\n" % workers)
            sys.exit(2)
        n_ipcsub = args.ipcsub_workers
    elif ipcsub_env:
        n_ipcsub = 0 if os.environ.get(ipcsub_env) == "0" else default_ipcsub_workers(workers)
    else:
        n_ipcsub = None
    args._ipcsub_workers = n_ipcsub
    mix_slots = None
    mix_plans = None
    map_specs = None
    if args.build_mix:
        try:
            mix_slots = buildmix.parse_build_mix(
                args.build_mix, current_spec(), shares_spec=args.build_shares, mock=args.mock)
        except ValueError as e:
            sys.stderr.write("[engine] --build-mix: %s\n" % e)
            sys.exit(2)
        if args.config_variants:
            if current_spec().variant:
                sys.stderr.write("[engine] --config-variants and --variant exclude each other\n")
                sys.exit(2)
            if not current_spec().has_variants():
                sys.stderr.write("[engine] target %r has no instance variants "
                                 "(instance_variant)\n" % current_spec().target)
                sys.exit(2)
        if args.fast_txn_workers:
            if not (0 < args.fast_txn_workers <= workers):
                sys.stderr.write("[engine] --fast-txn-workers needs 1..%d\n" % workers)
                sys.exit(2)
            if args.fast_txn_ms <= 0:
                sys.stderr.write("[engine] --fast-txn-ms must be > 0\n")
                sys.exit(2)
            if current_spec().txn_timeout is not None:
                sys.stderr.write("[engine] --fast-txn-workers and --txn-timeout exclude each other\n")
                sys.exit(2)
            if not getattr(current_spec().module(), "HAS_TXN_TIMEOUT", False):
                sys.stderr.write("[engine] target %r does not support --fast-txn-workers\n"
                                 % current_spec().target)
                sys.exit(2)
        if args.nogesture_workers and (args.nogesture_workers < 0
                                       or not hasattr(current_spec().module(), "no_gesture_variant")):
            sys.stderr.write("[engine] --nogesture-workers needs a target with config variants "
                             "(no_gesture_variant) and N >= 0\n")
            sys.exit(2)
        if args.max_wait_ms is not None and args.max_wait_ms < 0:
            sys.stderr.write("[engine] --max-wait-ms must be >= 0\n")
            sys.exit(2)
        if args.ndebug_max_rate_ratio < 0:
            sys.stderr.write("[engine] --ndebug-max-rate-ratio must be >= 0\n")
            sys.exit(2)
        try:
            mix_plans, map_specs = buildmix.plan_workers(
                mix_slots, workers,
                x11_workers=args.x11_workers,
                ndebug_workers=args.ndebug_workers,
                config_variants=args.config_variants,
                config_variant_workers=args.config_variant_workers,
                nogesture_workers=args.nogesture_workers,
                fast_txn_workers=args.fast_txn_workers,
                fast_txn_ms=args.fast_txn_ms,
                max_wait_ms=args.max_wait_ms,
                state_feedback=args.state_feedback,
                state_feedback_workers=args.state_feedback_workers,
                lsan_worker=args.lsan_worker,
                ipcsub_workers=n_ipcsub,
                no_cov=args.no_cov,
                mock=args.mock,
                fingerprint_fn=build_fingerprint,
            )
        except ValueError as e:
            sys.stderr.write("[engine] --build-mix: %s\n" % e)
            sys.exit(2)
        n_normal_cov = sum(1 for p in mix_plans if p["coverage"] and not p["is_ndebug"])
        n_ndebug_cov = sum(1 for p in mix_plans if p["coverage"] and p["is_ndebug"])
        shared = Shared(workers, n_maps=max(1, len(map_specs)),
                        map_names=[m["name"] for m in map_specs] or [None],
                        n_normal_cov=n_normal_cov,
                        n_ndebug_cov=n_ndebug_cov,
                        ndebug_max_rate_ratio=args.ndebug_max_rate_ratio)
        load_states_bin(out, shared)
        for ms in map_specs:
            loaded = (not getattr(args, "reprime", False) and ms["fp"] is not None
                      and load_virgin(out, shared, ms["fp"], map_id=ms["id"],
                                      map_name=ms["name"], load_states=False))
            ms["virgin_loaded"] = loaded
            if loaded:
                sys.stderr.write("[engine] build-mix map %s: loaded persisted virgin map "
                                 "(%d edges, fp=%s); skipping seed priming\n"
                                 % (ms["name"], shared.edges_seen(ms["id"]), ms["fp"]))
        for slot in mix_slots:
            sw = [p for p in mix_plans if p["build_name"] == slot.name]
            smaps = [m["name"] for m in map_specs if m.get("slot") == slot.name]
            sys.stderr.write("[engine] build-mix %s (%s): %d workers (x11=%d, ndebug=%d, "
                             "variants=%d, share=%.2f, maps=%s)\n" % (
                                 slot.name, slot.build, len(sw),
                                 sum(1 for p in sw if p["is_x11"]),
                                 sum(1 for p in sw if p["is_ndebug"]),
                                 sum(1 for p in sw if p["is_variant"]),
                                 slot.weight, ",".join(smaps) or "none"))
        if n_ndebug_cov:
            sys.stderr.write("[engine] build-mix ndebug coverage enabled (%d worker(s), "
                             "corpus cap ratio=%.2fx)\n"
                             % (n_ndebug_cov, args.ndebug_max_rate_ratio))
        args._build_mix_slots = mix_slots
        args._build_mix_plans = mix_plans
        args._map_specs = map_specs
        args._virgin_fp = map_specs[0]["fp"] if map_specs else None
        args._virgin_loaded = bool(map_specs) and all(m["virgin_loaded"] for m in map_specs)
    else:
        xspec = None
        if args.x11_workers:
            xspec = x11_spec(current_spec())
            if xspec is None or x11_enabled() or not (0 < args.x11_workers <= workers):
                sys.stderr.write("[engine] --x11-workers needs 0..%d, a build without an X server, "
                                 "and its X11 build installed with the same coverage layout "
                                 "(target x11_build)\n" % workers)
                sys.exit(2)
        # --ndebug-workers: the N workers before the --config-variant-workers
        # ones (after the X11 ones; never worker 0, which primes the corpus)
        nspec, nd_lo, nd_hi = None, workers, workers
        if args.ndebug_workers:
            nspec = ndebug_spec(current_spec())
            nd_hi = workers - (args.config_variant_workers or 0)
            nd_lo = nd_hi - args.ndebug_workers
            if nspec is None or args.ndebug_workers < 0 or nd_lo < max(1, args.x11_workers or 0):
                sys.stderr.write("[engine] --ndebug-workers needs the target's NDEBUG build "
                                 "installed (target ndebug_build) and room next to worker 0, "
                                 "--x11-workers and --config-variant-workers (%d workers)\n"
                                 % workers)
                sys.exit(2)
            sys.stderr.write("[engine] workers %d..%d: %s (no coverage, corpus read-only)\n"
                             % (nd_lo, nd_hi - 1, nspec.build))
        if args.config_variants:
            if current_spec().variant:
                sys.stderr.write("[engine] --config-variants and --variant exclude each other\n")
                sys.exit(2)
            if not current_spec().has_variants():
                sys.stderr.write("[engine] target %r has no instance variants "
                                 "(instance_variant)\n" % current_spec().target)
                sys.exit(2)
        fast_txn_wids = set()
        if args.fast_txn_workers:
            if not (0 < args.fast_txn_workers <= workers):
                sys.stderr.write("[engine] --fast-txn-workers needs 1..%d\n" % workers)
                sys.exit(2)
            if args.fast_txn_ms <= 0:
                sys.stderr.write("[engine] --fast-txn-ms must be > 0\n")
                sys.exit(2)
            if current_spec().txn_timeout is not None:
                sys.stderr.write("[engine] --fast-txn-workers and --txn-timeout exclude each other\n")
                sys.exit(2)
            if not getattr(current_spec().module(), "HAS_TXN_TIMEOUT", False):
                sys.stderr.write("[engine] target %r does not support --fast-txn-workers\n"
                                 % current_spec().target)
                sys.exit(2)
            n_fast = args.fast_txn_workers
            fast_txn_wids = {wid for wid in range(workers)
                             if (wid * n_fast) // workers != ((wid + 1) * n_fast) // workers}
        if args.max_wait_ms is not None and args.max_wait_ms < 0:
            sys.stderr.write("[engine] --max-wait-ms must be >= 0\n")
            sys.exit(2)
        shared = Shared(workers)
        fp = build_fingerprint(current_spec(), mock=args.mock) if not args.no_cov else None
        virgin_loaded = (not getattr(args, "reprime", False) and fp is not None
                         and load_virgin(out, shared, fp))
        map_specs = [{"id": 0, "name": None, "slot": None, "spec": current_spec(),
                      "fp": fp, "install_fp": buildmix.install_fp_for(current_spec(), mock=args.mock),
                      "virgin_loaded": virgin_loaded}] if not args.no_cov else []
        args._map_specs = map_specs
        args._virgin_fp = fp
        args._virgin_loaded = virgin_loaded
        if virgin_loaded:
            sys.stderr.write("[engine] loaded persisted virgin map (%d edges, fp=%s); skipping seed priming\n"
                             % (shared.edges_seen(), fp))
    # --known: count these buckets/sites but never re-confirm/minimize them.
    # Also preload confirmed buckets already in <out>/{crashes,hangs,state}
    # when resuming into an existing out dir (just as ubsan/ is preloaded),
    # so restarting a campaign never re-confirms or re-minimizes its own
    # findings even if the caller omits --known <out>/state.
    known_dirs = list(args.known or [])
    seen_dirs = {os.path.realpath(d) for d in known_dirs}
    for sub in ("crashes", "hangs", "state"):
        sd = os.path.join(out, sub)
        if os.path.isdir(sd) and os.path.realpath(sd) not in seen_dirs:
            known_dirs.append(sd)
            seen_dirs.add(os.path.realpath(sd))
    kc, ku, kinfo = load_known(known_dirs)
    for h in kc:
        shared.seen_sigs[h] = "confirmed"
    for k in ku:
        shared.ubsan_sites[k] = "known"
    # resuming into an existing out dir: its own sites are not new again
    udir = os.path.join(out, "ubsan")
    if os.path.isdir(udir):
        for name in os.listdir(udir):
            if os.path.exists(os.path.join(udir, name, "site.json")):
                shared.ubsan_sites.setdefault(name, "new")
    args._known_info = kinfo
    # resuming into an existing out dir: per-build hits add up across runs
    # (a release-only trip is rare; one run's counts would hide it)
    load_hits_by_build(shared, out)
    load_ubsan_build_hits(shared, out)
    args._known_n = len(kc)
    sys.stderr.write("[engine] rng_seed=%d known: %d crash buckets, %d ubsan sites%s "
                     "ubsan_nonfatal=%s config_variants=%s state_feedback=%s%s\n" % (
                         args.rng_seed, len(kc), len(ku),
                         (" (name mismatch: %s)" % kinfo["name_mismatch"])
                         if kinfo["name_mismatch"] else "", args.ubsan_nonfatal,
                         args.config_variants or current_spec().variant or False,
                         args.state_feedback,
                         (" ipcsub_workers=%d/%d" % (n_ipcsub, workers))
                         if n_ipcsub is not None else ""))
    run_until = time.time() + args.duration
    rq_run_id = "%d-%d" % (os.getpid(), int(time.time() * 1000))
    prior_reqstats = rq_load_prior(out)
    for wid in range(workers):
        try:
            os.unlink(os.path.join(out, "worker%d" % wid, "reqstats.json"))
        except FileNotFoundError:
            pass
    procs = []
    if mix_plans is not None:
        any_loaded = any(m.get("virgin_loaded") for m in map_specs)
        seed_writer_mid = None
        if not any_loaded:
            for ms in map_specs:
                if not ms.get("virgin_loaded") and not ms.get("is_ndebug"):
                    seed_writer_mid = ms["id"]
                    break
            if seed_writer_mid is None:
                for ms in map_specs:
                    if not ms.get("virgin_loaded"):
                        seed_writer_mid = ms["id"]
                        break
        cross_dicts = [s.to_cross_dict() for s in mix_slots] if len(mix_slots) > 1 else None
        for pl in mix_plans:
            wid = pl["wid"]
            w_txn = pl["txn_timeout"]
            eff_txn = w_txn if w_txn is not None else pl["spec"].txn_timeout
            if args.max_wait_ms is not None:
                w_max_wait = args.max_wait_ms
            elif eff_txn is not None:
                w_max_wait = min(Mutator.MAX_WAIT_MS, max(120, eff_txn * 3))
            else:
                w_max_wait = None
            ms = map_specs[pl["map_id"]] if pl["map_id"] is not None else None
            w_primers = ms["primers"] if ms is not None else []
            w_skip_prime = True if ms is None else bool(ms.get("virgin_loaded"))
            w_write_seeds = (ms is not None and ms["id"] == seed_writer_mid)
            w = Worker(wid, pl["build"], out, shared, args.seeds, pl["coverage"],
                       args.restart_n, args.last_k, args.mock, run_until,
                       rng_seed=args.rng_seed, ubsan_nonfatal=args.ubsan_nonfatal,
                       config_variants=pl["is_variant"],
                       x11_spec=pl["spec"] if pl["is_x11"] else None,
                       ndebug_spec=pl["spec"] if pl["is_ndebug"] else None,
                       state_checks=None if args.state_checks == "none" else args.state_checks,
                       exit_reports=args.exit_reports, primers=w_primers,
                       skip_prime=w_skip_prime,
                       state_feedback=pl["state_feedback"],
                       lsan=pl["lsan"],
                       txn_timeout=w_txn, max_wait_ms=w_max_wait,
                       nogesture=pl["nogesture"],
                       build_name=pl["build_name"],
                       worker_spec=pl["spec"],
                       map_id=pl["map_id"] or 0,
                       write_seed_copies=w_write_seeds,
                       cross_builds=cross_dicts,
                       ndebug_cov=bool(pl["is_ndebug"] and pl["coverage"]),
                       ipcsub=pl["ipcsub"])
            w.rq.run_id = rq_run_id
            p = mp.Process(target=w.run, name="w%d-%s" % (wid, pl["build_name"]))
            p.start()
            procs.append(p)
    else:
        # the workers that may save to the corpus (NDEBUG workers only read it)
        # prime it, each from a share of the seeds, on the default config
        # (--config-variant-workers only when all of them are)
        nv = workers - args.config_variant_workers if args.config_variants and \
            args.config_variant_workers is not None else workers
        primers = [(wid, wid < (args.x11_workers or 0)) for wid in range(workers)
                   if not nd_lo <= wid < nd_hi and (wid < nv or nv == 0)]

        # --nogesture-workers N: the first N odd workers (never worker 0) run
        # without gesture bindings
        ng_wids = set(range(1, workers, 2)[:args.nogesture_workers or 0])
        if args.nogesture_workers and (args.nogesture_workers < 0
                                       or not hasattr(current_spec().module(), "no_gesture_variant")):
            sys.stderr.write("[engine] --nogesture-workers needs a target with config variants "
                             "(no_gesture_variant) and N >= 0\n")
            sys.exit(2)
        sf_workers = None
        if args.state_feedback != "off" and args.state_feedback_workers is not None:
            cov_wids = [wid for wid in range(workers) if not (nd_lo <= wid < nd_hi)]
            sf_workers = set(cov_wids[:args.state_feedback_workers])
        lsan_wid = None
        if args.lsan_worker:
            non_nd = [wid for wid in range(workers) if not (nd_lo <= wid < nd_hi)]
            lsan_wid = non_nd[-1] if non_nd else 0
        ipcsub_wids = None
        if n_ipcsub is not None:
            cov_wids = [wid for wid in range(workers) if not (nd_lo <= wid < nd_hi)]
            ipcsub_wids = select_ipcsub_wids(workers, n_ipcsub, cov_wids=cov_wids)
        for wid in range(workers):
            w_txn = args.fast_txn_ms if wid in fast_txn_wids else None
            eff_txn = w_txn if w_txn is not None else current_spec().txn_timeout
            if args.max_wait_ms is not None:
                w_max_wait = args.max_wait_ms
            elif eff_txn is not None:
                w_max_wait = min(Mutator.MAX_WAIT_MS, max(120, eff_txn * 3))
            else:
                w_max_wait = None
            w = Worker(wid, args.build, out, shared, args.seeds, not args.no_cov,
                       args.restart_n, args.last_k, args.mock, run_until,
                       rng_seed=args.rng_seed, ubsan_nonfatal=args.ubsan_nonfatal,
                       config_variants=args.config_variants and (
                           args.config_variant_workers is None
                           or wid >= workers - args.config_variant_workers),
                       x11_spec=xspec if wid < (args.x11_workers or 0) else None,
                       ndebug_spec=nspec if nd_lo <= wid < nd_hi else None,
                       state_checks=None if args.state_checks == "none" else args.state_checks,
                       exit_reports=args.exit_reports, primers=primers,
                       skip_prime=virgin_loaded,
                       state_feedback=(sf_workers is None or wid in sf_workers),
                       lsan=(wid == lsan_wid),
                       txn_timeout=w_txn, max_wait_ms=w_max_wait,
                       nogesture=wid in ng_wids,
                       ipcsub=(wid in ipcsub_wids) if ipcsub_wids is not None else None)
            w.rq.run_id = rq_run_id
            p = mp.Process(target=w.run, name="w%d" % wid)
            p.start()
            procs.append(p)

    def _save_all_virgins():
        if args.no_cov:
            return
        for idx_m, ms in enumerate(map_specs):
            save_virgin(out, shared, ms["fp"], map_id=ms["id"], map_name=ms["name"],
                        save_states=(idx_m == 0), install_fp=ms.get("install_fp"))

    stats_path = os.path.join(out, "stats.json")
    last_mem_warn = 0
    last_periodic = 0
    try:
        while time.time() < run_until and any(p.is_alive() for p in procs):
            write_stats(stats_path, shared, workers, args)
            ma = mem_available()
            now = time.time()
            if now - last_periodic >= PERIODIC_S:
                last_periodic = now
                write_periodic(out, shared, workers,
                               prior_reqstats=prior_reqstats, rq_run_id=rq_run_id)
                _save_all_virgins()
            if ma is not None and ma < MEM_WARN_BYTES and now - last_mem_warn > 30:
                sys.stderr.write("[engine] WARNING: MemAvailable %.2f GiB < 1 GiB\n" % (ma / 2 ** 30))
                last_mem_warn = now
            time.sleep(10)
    except KeyboardInterrupt:
        pass
    finally:
        shared.stop.set()
        for p in procs:
            p.join(timeout=20)
            if p.is_alive():
                p.terminate()
        for p in procs:
            p.join(timeout=5)
        write_stats(stats_path, shared, workers, args, final=True)
        write_periodic(out, shared, workers,
                       prior_reqstats=prior_reqstats, rq_run_id=rq_run_id)
        _save_all_virgins()
        # stamp final occurrence counts into each crash dir's (and each
        # stack-keyed hang dir's) repro.json
        hbb = hits_by_build(shared)
        for sub in ("crashes", "hangs", "state"):
            cdir = os.path.join(out, sub)
            if not os.path.isdir(cdir):
                continue
            for name in os.listdir(cdir):
                rj = os.path.join(cdir, name, "repro.json")
                if os.path.exists(rj) and (sub != "hangs" or name in shared.hits):
                    try:
                        r = json.load(open(rj))
                        r["hits"] = shared.hits.get(name, 1)
                        if name in hbb:
                            r["hits_by_build"] = hbb[name]
                        atomic_json(rj, r, indent=2)
                    except Exception:
                        pass
    c = shared.counters
    died = c.get("workers_died", 0)
    print(json.dumps({"execs": c.get("execs"), "crashes": c.get("crashes"),
                      "hangs": c.get("hangs"), "corpus": c.get("corpus"),
                      "edges": shared.total_edges_seen(),
                      **({"edges_by_build": shared.edges_by_map()} if mix_slots else {}),
                      "workers_died": died,
                      "ubsan_sites": c.get("ubsan_sites", 0),
                      "known_hits": sum(v for k, v in dict(shared.hits).items()
                                        if shared.seen_sigs.get(k) == "confirmed"
                                        and not os.path.isdir(os.path.join(out, "crashes", k))
                                        and not os.path.isdir(os.path.join(out, "hangs", k))
                                        and not os.path.isdir(os.path.join(out, "state", k))),
                      "rng_seed": args.rng_seed}, indent=2))
    if died:
        sys.stderr.write("[engine] %d worker(s) died with an exception\n" % died)
        sys.exit(3)


def write_stats(path, shared, workers, args, final=False):
    c = dict(shared.counters)
    elapsed = max(1e-6, time.time() - c.get("start", time.time()))
    execs = c.get("execs", 0)
    data = {
        "ts": time.time(), "elapsed_s": round(elapsed, 1),
        "execs": execs, "execs_per_s": round(execs / elapsed, 2),
        "execs_per_s_per_worker": round(execs / elapsed / max(1, workers), 2),
        "edges": shared.total_edges_seen(),       # from virgin map(s)
        "edge_bucket_bits": c.get("edges", 0),    # total bucket-bits retired
        "virgin_loaded": bool(getattr(args, "_virgin_loaded", False)),
        "prime_s": round(c.get("prime_ms", 0) / 1000.0, 1),
        "corpus": c.get("corpus", 0),
        "crashes": c.get("crashes", 0), "boot_crashes": c.get("boot_crashes", 0),
        "hangs": c.get("hangs", 0), "client_timeouts": c.get("client_timeouts", 0),
        "state": c.get("state", 0), "state_violations": c.get("state_violations", 0),
        "state_checks": getattr(args, "state_checks", None),
        "skips": c.get("skips", 0), "parse_errs": c.get("parse_errs", 0),
        "client_crashes": c.get("client_crashes", 0),
        "client_connect_failed": c.get("client_connect_failed", 0),
        "client_internal_err": c.get("client_internal_err", 0),
        "per_boot_fallback": c.get("per_boot_fallback", 0),
        "x11_parents_dropped": c.get("x11_parents_dropped", 0),  # x11 programs, no X
        "confirms": c.get("confirms", 0),              # re-runs of a case with new bits
        "cov_confirms": c.get("cov_confirms", 0),      # re-runs triggered by new cov bits
        "confirm_kept": c.get("confirm_kept", 0),      # ... that reproduced some
        "confirm_rate": round(c.get("confirm_kept", 0) / c["cov_confirms"], 4)
        if c.get("cov_confirms") else (
            round(c.get("confirm_kept", 0) / c["confirms"], 4) if c.get("confirms") else 0.0
        ),
        "flaky_bits": c.get("flaky_bits", 0),          # new bits only one run had
        "flaky_retired": c.get("flaky_retired", 0),    # ... retired after FLAKY_MISSES
        "ops": c.get("ops", 0),
        "skip_ratio": round(c.get("skips", 0) / c["ops"], 4) if c.get("ops") else 0.0,
        "skips_per_exec": round(c.get("skips", 0) / execs, 2) if execs else 0.0,
        "ubsan_nonfatal": bool(getattr(args, "ubsan_nonfatal", False)),
        "ubsan_sites": c.get("ubsan_sites", 0),          # new sites (dirs) this run
        "ubsan_reports": c.get("ubsan_reports", 0),      # all reports incl. known/repeat
        "ubsan_sites_known": sum(1 for v in shared.ubsan_sites.values() if v == "known"),
        "known_crash_buckets": getattr(args, "_known_n", 0),
        "rng_seed": getattr(args, "rng_seed", None),
        "config_variants": bool(getattr(args, "config_variants", False)),
        "config_variant_workers": getattr(args, "config_variant_workers", None),
        "x11_workers": getattr(args, "x11_workers", None),
        "ndebug_workers": getattr(args, "ndebug_workers", None),
        "nogesture_workers": getattr(args, "nogesture_workers", None),
        "ipcsub_workers": getattr(args, "_ipcsub_workers", getattr(args, "ipcsub_workers", None)),
        "fast_txn_workers": getattr(args, "fast_txn_workers", 0),
        "fast_txn_ms": getattr(args, "fast_txn_ms", None) if getattr(args, "fast_txn_workers", 0) else None,
        "max_wait_ms": getattr(args, "max_wait_ms", None),
        "execs_by_build": {k.split(":", 1)[1]: v for k, v in sorted(c.items())
                           if k.startswith("execs_build:")},
        "x11_kill": bool(getattr(args, "x11_kill", False)),
        "x11_kills": c.get("x11_kills", 0),            # X server / WM kills done
        "x11_kills_young": c.get("x11_kills_young", 0),  # skipped: server too young
        "x11_kills_back": c.get("x11_kills_back", 0),  # server back within the op
        "x11_kills_client": c.get("x11_kills_client", 0),  # XKillClient on a program's client
        "x11_struct": bool(getattr(args, "x11_struct", False)),
        "x11_xfer": bool(getattr(args, "x11_xfer", False)),
        "target_restarts": c.get("target_restarts", 0),  # reboots the target asked for
        "txn_weight": getattr(args, "txn_weight", 0),
        "proto_weight": getattr(args, "proto_weight", 0),
        "variant": current_spec().variant,
        "renderer": current_spec().renderer_name(),
        "workers_died": c.get("workers_died", 0),
        "state_feedback": getattr(args, "state_feedback", "off"),
        "state_feedback_workers": getattr(args, "state_feedback_workers", None),
        "states": c.get("states", 0),                  # distinct state features
        "state_kept": c.get("state_kept", 0),          # corpus programs kept for a state
        "state_flaky": c.get("state_flaky", 0),        # new state not seen on re-run
        "state_sigs": c.get("state_sigs", 0),          # distinct whole-checkpoint states
        "state_kept_per_kexec": round(1000 * c.get("state_kept", 0) / execs, 3) if execs else 0.0,
        "workers": workers, "target": current_spec().label(), "build": args.build,
        "backend": BACKEND_KIND,
        "model": MODEL_SOURCE, "final": final,
    }
    if any(c.get(k) for k in ("confirms_ipcsub", "confirms_no_ipcsub")):
        lane_stats = {}
        for lane, suf in (("ipcsub", "_ipcsub"), ("no_ipcsub", "_no_ipcsub")):
            lc = c.get("confirms" + suf, 0)
            lcc = c.get("cov_confirms" + suf, 0)
            lk = c.get("confirm_kept" + suf, 0)
            lf = c.get("flaky_bits" + suf, 0)
            denom = lcc or lc
            lane_stats[lane] = {
                "confirms": lc,
                "cov_confirms": lcc,
                "confirm_kept": lk,
                "confirm_rate": round(lk / denom, 4) if denom else 0.0,
                "flaky_bits": lf,
            }
        data["ipcsub_stats"] = lane_stats
    mix_slots = getattr(args, "_build_mix_slots", None)
    mix_plans = getattr(args, "_build_mix_plans", None)
    map_specs = getattr(args, "_map_specs", None) or []
    if mix_slots and mix_plans is not None:
        data["build_mix"] = {
            s.name: {"build": s.build, "root": s.root, "weight": s.weight}
            for s in mix_slots
        }
        data["edges_by_build"] = shared.edges_by_map()
        data["virgin_loaded_by_build"] = {
            m["name"]: bool(m.get("virgin_loaded")) for m in map_specs if m.get("name")
        }
        data["map_details"] = {
            m["name"]: {
                "slot": m.get("slot"),
                "build": m["spec"].build if m.get("spec") else None,
                "role": m.get("role", "normal"),
                "workers": len(m.get("wids") or ()),
                "edges": shared.edges_seen(m["id"]),
                "virgin_loaded": bool(m.get("virgin_loaded")),
                "fingerprint": m.get("fp"),
            }
            for m in map_specs if m.get("name")
        }
        if getattr(shared, "n_ndebug_cov", 0) > 0:
            data["normal_corpus_kept"] = c.get("normal_corpus_kept", 0)
            data["ndebug_corpus_kept"] = c.get("ndebug_corpus_kept", 0)
            data["ndebug_corpus_capped"] = c.get("ndebug_corpus_capped", 0)
            data["ndebug_corpus_rate"] = shared.corpus_rate_stats()
        by_b = {}
        for s in mix_slots:
            sw = [p for p in mix_plans if p["build_name"] == s.name]
            nw = len(sw)
            ex_b = c.get("execs_b:" + s.name, 0)
            rb = c.get("reboots_b:" + s.name, 0)
            rb_s = round(c.get("reboot_ms_b:" + s.name, 0) / 1000.0, 2)
            crb = c.get("crash_reboots_b:" + s.name, 0)
            crb_s = round(c.get("crash_reboot_ms_b:" + s.name, 0) / 1000.0, 2)
            kcrb = c.get("known_crash_reboots_b:" + s.name, 0)
            kcrb_s = round(c.get("known_crash_reboot_ms_b:" + s.name, 0) / 1000.0, 2)
            slot_maps = {m["name"]: shared.edges_seen(m["id"])
                         for m in map_specs if m.get("slot") == s.name}
            ws = elapsed * max(1, nw)
            by_b[s.name] = {
                "build": s.build,
                "workers": nw,
                "x11_workers": sum(1 for p in sw if p["is_x11"]),
                "ndebug_workers": sum(1 for p in sw if p["is_ndebug"]),
                "variant_workers": sum(1 for p in sw if p["is_variant"]),
                **({"ipcsub_workers": sum(1 for p in sw if p.get("ipcsub"))}
                   if any(p.get("ipcsub") is not None for p in sw) else {}),
                "execs": ex_b,
                "execs_per_s": round(ex_b / elapsed, 2),
                "execs_per_s_per_worker": round(ex_b / elapsed / max(1, nw), 2),
                "edges": slot_maps.get(s.name, sum(slot_maps.values())),
                "maps": slot_maps,
                "reboots": rb,
                "reboot_s": rb_s,
                "crash_reboots": crb,
                "crash_reboot_s": crb_s,
                "known_crash_reboots": kcrb,
                "known_crash_reboot_s": kcrb_s,
                "known_crash_time_pct": round(100.0 * kcrb_s / ws, 2) if ws > 0 else 0.0,
            }
        data["by_build"] = by_b
        data["cross_replays"] = c.get("cross_replays", 0)
        data["cross_repro_same"] = c.get("cross_repro_same", 0)
        data["cross_repro_diff"] = c.get("cross_repro_diff", 0)
    atomic_json(path, data, indent=2)


def hits_by_build(shared):
    """bucket -> {build: {kind: occurrences}}"""
    out = {}
    for (key, build, kind), n in sorted(dict(shared.build_hits).items()):
        out.setdefault(key, {}).setdefault(build, {})[kind] = n
    return out


def load_hits_by_build(shared, out):
    """Seed shared.build_hits from <out>/hits_by_build.json of an earlier
    run into the same out dir (absent: start empty)."""
    p = os.path.join(out, "hits_by_build.json")
    seed = {}
    try:
        with open(p) as f:
            old = json.load(f)
        for key, builds in old.items():
            for build, kinds in builds.items():
                for kind, n in kinds.items():
                    if isinstance(n, int) and n > 0:
                        seed[(key, build, kind)] = n
    except FileNotFoundError:
        return
    except (OSError, ValueError, AttributeError):
        sys.stderr.write("[engine] %s unreadable; per-build hits start empty\n" % p)
        return
    shared.build_hits.update(seed)


def ubsan_hits_by_build(shared):
    """site_key -> {build_label: count}"""
    out = {}
    ubh = getattr(shared, "ubsan_build_hits", None)
    if ubh is None:
        return out
    for (key, build), n in sorted(dict(ubh).items()):
        out.setdefault(key, {})[build] = n
    return out


def load_ubsan_build_hits(shared, out):
    """Seed shared.ubsan_build_hits from <out>/ubsan_hits.json of an earlier run."""
    ubh = getattr(shared, "ubsan_build_hits", None)
    if ubh is None:
        return
    p = os.path.join(out, "ubsan_hits.json")
    seed = {}
    try:
        with open(p) as f:
            old = json.load(f)
        for key, entry in old.items():
            hbb = entry.get("hits_by_build") if isinstance(entry, dict) else None
            if isinstance(hbb, dict):
                for build, n in hbb.items():
                    if isinstance(n, int) and n > 0:
                        seed[(key, build)] = n
    except (FileNotFoundError, OSError, ValueError, AttributeError):
        return
    ubh.update(seed)


def write_periodic(out, shared, workers, prior_reqstats=None, rq_run_id=None):
    """hits.json, hits_by_build.json, ubsan_hits.json, site.json hit counts,
    merged reqstats.json (and per-build/renderer reqstats/*.json). Parent-only
    writer (workers create site dirs once), all atomic."""
    try:
        atomic_json(os.path.join(out, "hits.json"), dict(sorted(dict(shared.hits).items())))
        atomic_json(os.path.join(out, "hits_by_build.json"),
                    dict(sorted(hits_by_build(shared).items())))
        ts = getattr(shared, "timeout_sigs", None)
        if ts:
            atomic_json(os.path.join(out, "client_timeouts.json"),
                        dict(sorted(dict(ts).items(), key=lambda kv: (-kv[1], kv[0]))))
    except Exception:
        pass
    try:
        uh = dict(shared.ubsan_hits)
        ubh = ubsan_hits_by_build(shared)
        u_out = {}
        for k, v in sorted(uh.items()):
            ent = {"hits": v, "status": shared.ubsan_sites.get(k, "new")}
            if k in ubh:
                ent["hits_by_build"] = ubh[k]
            u_out[k] = ent
        atomic_json(os.path.join(out, "ubsan_hits.json"), u_out)
        udir = os.path.join(out, "ubsan")
        cache = getattr(write_periodic, "_written", {})
        for k, v in uh.items():
            sj = os.path.join(udir, k, "site.json")
            if cache.get(k) == (v, ubh.get(k)) or not os.path.exists(sj):
                continue
            try:
                j = json.load(open(sj))
            except (OSError, ValueError):
                continue
            j["hits"] = v
            if k in ubh:
                j["hits_by_build"] = ubh[k]
            atomic_json(sj, j, indent=2)
            cache[k] = (v, dict(ubh[k]) if k in ubh else None)
        write_periodic._written = cache
    except Exception:
        pass
    try:
        parts = []
        for wid in range(workers):
            pth = os.path.join(out, "worker%d" % wid, "reqstats.json")
            if os.path.exists(pth):
                try:
                    d = json.load(open(pth))
                except (OSError, ValueError):
                    continue
                if rq_run_id and d.get("run_id") != rq_run_id:
                    continue
                parts.append(d)
        if parts:
            mkey = (BACKEND_KIND, current_spec().renderer_name())
            cache = getattr(write_periodic, "_models", {})
            model = cache.get(mkey)
            if model is None:
                try:
                    model = load_model(BACKEND_KIND == "mock")
                    cache[mkey] = model
                    write_periodic._models = cache
                except Exception:
                    pass
            rq_write_merged(out, parts, prior=prior_reqstats, model=model)
    except Exception:
        pass


# =========================================================================
# triage + minimize subcommands
# =========================================================================

def _load_crash_programs(cdir):
    """Load the programs listed in repro.json (authoritative order), not a glob."""
    rj = os.path.join(cdir, "repro.json")
    names = None
    if os.path.exists(rj):
        try:
            names = json.load(open(rj)).get("programs")
        except Exception:
            names = None
    progs = []
    if names:
        for rel in names:
            p = os.path.join(cdir, rel)
            if os.path.exists(p):
                progs.append(Program.parse(open(p).read()))
        return progs
    pd = os.path.join(cdir, "programs")   # fallback
    if os.path.isdir(pd):
        for fn in sorted(os.listdir(pd)):
            if fn.endswith(".wlfz"):
                progs.append(Program.parse(open(os.path.join(pd, fn)).read()))
    return progs


def cmd_triage(args):
    crashes = os.path.join(args.out, "crashes")
    if not os.path.isdir(crashes):
        print("no crashes dir")
        return
    shared = _SoloShared()
    seen = {}
    report = []
    base_spec = current_spec()
    for name in sorted(os.listdir(crashes)):
        cdir = os.path.join(crashes, name)
        if not os.path.isdir(cdir):
            continue
        repro = {}
        rj = os.path.join(cdir, "repro.json")
        if os.path.exists(rj):
            repro = json.load(open(rj))
        sig = repro.get("stack_sig", "")
        build = repro.get("build", args.build)
        set_spec(spec_from_repro(repro, base_spec))
        progs = _load_crash_programs(cdir)
        nonfatal = bool(args.ubsan_nonfatal or repro.get("ubsan_nonfatal"))
        w = _solo_worker(build, args.out, shared, ubsan_nonfatal=nonfatal,
                         state_checkpoints=repro.get("state_checkpoints"))
        ok = w.reproduces(progs, sig) if progs else False
        sig_hash = hashlib.sha1((sig or name).encode()).hexdigest()[:12]
        dup = sig_hash in seen
        seen.setdefault(sig_hash, name)
        report.append({"crash": name, "reconfirmed": ok, "stack_sig": sig,
                       "duplicate_of": seen[sig_hash] if dup else None})
        w.bk.stop()
    print(json.dumps(report, indent=2))


def cmd_minimize(args):
    cdir = args.crash_dir
    repro = json.load(open(os.path.join(cdir, "repro.json")))
    sig = repro.get("stack_sig", "")
    build = repro.get("build")
    set_spec(spec_from_repro(repro, current_spec()))
    progs = _load_crash_programs(cdir)
    shared = _SoloShared()
    nonfatal = bool(args.ubsan_nonfatal or repro.get("ubsan_nonfatal"))
    w = _solo_worker(build, os.path.dirname(os.path.dirname(cdir)) or cdir, shared,
                     ubsan_nonfatal=nonfatal,
                     state_checkpoints=repro.get("state_checkpoints"))
    # a state bucket (kind state, stack_sig state|V) re-runs its checks
    w.state_checks = repro.get("state_checks")
    if not w.reproduces(progs, sig):
        print("does not reproduce; aborting minimize")
        w.bk.stop()
        return
    mini = w.minimize_programs(progs, sig)
    w._write_programs(cdir, mini)
    repro["programs"] = ["programs/%03d.wlfz" % i for i in range(len(mini))]
    repro["minimized"] = True
    json.dump(repro, open(os.path.join(cdir, "repro.json"), "w"), indent=2)
    w._write_run_sh(cdir, len(mini), kind=repro.get("kind"))
    print("minimized to %d programs" % len(mini))
    w.bk.stop()


class _SoloShared:
    """Minimal stand-in for Shared when triaging in one process."""
    def __init__(self):
        self.corpus_lock = _Nop()
        self.vlock = _Nop()
        self.seen_sigs = {}
        self.hits = {}
        self.build_hits = {}
        self.ubsan_sites = {}
        self.ubsan_hits = {}
        self.timeout_sigs = {}
        import collections
        self._c = collections.Counter()
        self.stop = _Flag()

    def bump(self, **kw):
        for k, v in kw.items():
            self._c[k] += v


class _Nop:
    def __enter__(self): return self
    def __exit__(self, *a): return False


class _Flag:
    def is_set(self): return False
    def set(self): pass


def _solo_worker(build, out, shared, ubsan_nonfatal=False, state_checkpoints=False):
    w = Worker.__new__(Worker)
    w.ubsan_nonfatal = ubsan_nonfatal
    w.wid = 99
    w.build = build
    w.out = out
    w.sh = shared
    w.coverage = False
    w.restart_n = 200
    w.last_k = 12
    w.mock = (build == "mock")
    w.rng = random.Random(7)
    w.model = load_model(w.mock)
    w.corpus_dir = os.path.join(out, "corpus")
    w.crash_dir = os.path.join(out, "crashes")
    w.hang_dir = os.path.join(out, "hangs")
    w.work = os.path.join(out, "triage_tmp")
    os.makedirs(w.work, exist_ok=True)
    w.history = []
    w.cases_since_start = 0
    w.run_until = time.time() + 1e9
    w._corpus_names = set()
    w._corpus = LazyPrograms()
    w._local = {}
    w._last_flush = time.time()
    w._calib = None
    w._calib_ref = None
    w._per_boot = False
    w._local_virgin = None
    w.rng_seed = 0
    w.config_variants = False
    w._init_extra()          # w.variant: the spec's (from repro.json)
    if state_checkpoints:    # the finding ran with the client's checkpoints
        env = state_hooks(w.mock, force=True)[1]
        w.replay_env = {env: os.devnull} if env else None
    w.bk = make_backend(build, 99, False, w.mock, ubsan_halt=not ubsan_nonfatal,
                        spec=w.spec())
    return w


# =========================================================================
# cmin subcommand: corpus minimization preserving edge-bucket coverage
# =========================================================================

CMIN_SKIP_DIRS = {"findings", "crashes", "hangs", "state", "ubsan", "orig", "triage_tmp"}


def _cmin_inputs(dirs):
    """[(path, size)] for every *.wlfz under dirs, skipping findings/,
    crashes/ (and hangs/, ubsan/, orig/, worker*/, dot-dirs); identical
    contents are listed once."""
    out, seen = [], set()
    for d in dirs:
        if os.path.isfile(d) and d.endswith(".wlfz"):
            walk = [(os.path.dirname(d), [], [os.path.basename(d)])]
        else:
            walk = os.walk(d)
        for root, subdirs, files in walk:
            subdirs[:] = sorted(x for x in subdirs if x not in CMIN_SKIP_DIRS
                                and not x.startswith(".") and not x.startswith("worker"))
            for fn in sorted(files):
                if not fn.endswith(".wlfz") or fn.startswith("."):
                    continue
                p = os.path.join(root, fn)
                try:
                    data = open(p, "rb").read()
                except OSError:
                    continue
                h = hashlib.sha1(data).digest()
                if h in seen:
                    continue
                seen.add(h)
                out.append((p, len(data)))
    return out


def _cmin_features(bucketed):
    """Nonzero bucket bits of a classified map -> array('I') of idx*8+bit."""
    import array
    a = array.array("I")
    for m in re.finditer(rb"[^\x00]", bucketed):
        i = m.start()
        a.append(i * 8 + (bucketed[i].bit_length() - 1))
    return a


def _cmin_worker(wid, build, mock, ubsan_halt, restart_n, items, q, spec_json=None):
    """Child: run each (idx, path, variant) on a coverage compositor of that
    instance variant, put (idx, why, feats)."""
    import tempfile
    if spec_json:
        set_spec(TargetSpec.from_json(spec_json))
    work = tempfile.mkdtemp(prefix="wlfz-cmin-w%d-" % wid)
    resp = os.path.join(work, "res.jsonl")
    bk = None
    n_since = 0
    cur = None                       # the running instance's variant

    def boot():
        nonlocal bk, n_since
        if bk is not None:
            bk.stop()
            bk = None
        bk = make_backend(build, 60 + wid, True, mock, seed=wid, ubsan_halt=ubsan_halt,
                          spec=current_spec().with_variant(cur))
        bk.start()
        n_since = 0
    try:
        for idx, path, variant in items:
            why, feats = None, None
            try:
                if bk is None or n_since >= restart_n or variant != cur or bk.needs_restart():
                    cur = variant
                    boot()
                n_since += 1
                bk.cov_reset()
                rc, results = bk.run_client([path], resp, timeout=8)
                state = bk.settle()
                raw = bk.cov_read()
                status = bk.status()
                if not ubsan_halt:
                    bk.ubsan_scan()          # keep the scan offset moving
                if status or state != "ok":
                    why = "crash" if (status and status.get("kind") != "hang") else "hang"
                elif rc == 5:
                    why = "hang"
                elif rc == 2 or (results and results[0].get("parse_error")):
                    why = "parse"
                elif rc not in (0,):
                    why = "client_rc%d" % rc
                else:
                    feats = _cmin_features(classify(raw)).tobytes()
                if why in ("crash", "hang"):
                    boot()
            except Exception as e:
                why = "error:%s" % type(e).__name__
                try:
                    boot()
                except Exception:
                    bk = None
            q.put((idx, why, feats))
    finally:
        q.put(None)
        if bk is not None:
            bk.stop()
        shutil.rmtree(work, ignore_errors=True)


def _cmin_shares(inputs, workers):
    """Split inputs [(path, size)] into `workers` lists of (idx, path,
    variant), each run in variant order so that a worker boots each of
    its variants once (corpus programs name the variant that found
    them: VARIANT_HDR; the others run on the spec's). Programs of one
    variant stay on one worker, except for chunks of a variant with more
    than a worker's share."""
    groups = {}
    for i, (path, _) in enumerate(inputs):
        try:
            with open(path) as f:
                v = program_variant(f.read(4096))
        except (OSError, ValueError):     # the client rejects it
            v = None
        v = v or current_spec().variant
        groups.setdefault(v, []).append(i)
    share = -(-len(inputs) // workers) if inputs else 1
    chunks = []
    for v, idx in groups.items():
        for k in range(0, len(idx), share):
            chunks.append((v, idx[k:k + share]))
    chunks.sort(key=lambda c: (-len(c[1]), c[0] or ""))
    out = [[] for _ in range(workers)]
    for v, idx in chunks:                     # largest first, to the least loaded
        w = min(range(workers), key=lambda j: len(out[j]))
        out[w] += [(i, inputs[i][0], v) for i in idx]
    for o in out:
        o.sort(key=lambda t: (t[2] or "", t[0]))
    return out


def _cmin_eval_build(inputs, build, spec, workers, mock, ubsan_halt, restart_n,
                     edges_only=False, label=None):
    """Run all `inputs` on one build and return (feats, virgin_bytes, skipped, done).
    `virgin_bytes` is the MAP_SIZE virgin map with every observed edge-bucket bit cleared."""
    import array
    tag = ("[%s] " % label) if label else ""
    sys.stderr.write("[cmin] %s%d unique inputs, %d workers, build=%s ubsan_nonfatal=%s\n"
                     % (tag, len(inputs), workers, build, not ubsan_halt))
    q = mp.Queue()
    procs = []
    spec_json = spec.to_json() if spec is not None else None
    for wid, items in enumerate(_cmin_shares(inputs, workers)):
        p = mp.Process(target=_cmin_worker, name="cmin%d" % wid,
                       args=(wid, build, mock, ubsan_halt, restart_n, items, q, spec_json))
        p.start()
        procs.append(p)
    feats = {}                      # idx -> array('I')
    virgin = bytearray(b"\xff" * MAP_SIZE)
    skipped = {}
    done = 0
    pending = workers
    last_log = time.time()
    while pending:
        try:
            m = q.get(timeout=60)
        except Exception:
            if not any(p.is_alive() for p in procs):
                break
            continue
        if m is None:
            pending -= 1
            continue
        idx, why, fb = m
        done += 1
        if why:
            k = why.split(":")[0]
            skipped[k] = skipped.get(k, 0) + 1
        elif fb is not None:
            a = array.array("I")
            a.frombytes(fb)
            for f in a:
                virgin[f >> 3] &= ~(1 << (f & 7))
            if edges_only:           # ignore hitcount buckets: feature = edge
                a = array.array("I", sorted({f >> 3 for f in a}))
            feats[idx] = a
        if time.time() - last_log > 30:
            last_log = time.time()
            sys.stderr.write("[cmin] %s%d/%d done\n" % (tag, done, len(inputs)))
    for p in procs:
        p.join(timeout=10)
    return feats, bytes(virgin), skipped, done


def _write_cmin_virgin(out_dir, map_name, fp, install_fp, new_virgin_bytes):
    """Merge `new_virgin_bytes` into any existing matching virgin map in
    `out_dir` (bitwise AND so seen bits are preserved) and write atomically."""
    if not fp:
        return None
    os.makedirs(out_dir, exist_ok=True)
    vpath, mpath = buildmix.virgin_paths(out_dir, map_name)
    merged = new_virgin_bytes
    for cand_v, cand_m in ([buildmix.virgin_paths(out_dir, map_name)]
                           + ([buildmix.virgin_paths(out_dir, None)] if map_name else [])):
        try:
            meta = json.load(open(cand_m))
            if meta.get("fingerprint") == fp and meta.get("map_size") == MAP_SIZE:
                old = open(cand_v, "rb").read()
                if len(old) == MAP_SIZE:
                    mi = int.from_bytes(old, "little") & int.from_bytes(new_virgin_bytes, "little")
                    merged = mi.to_bytes(MAP_SIZE, "little")
                    break
        except (OSError, ValueError):
            continue
    vtmp = vpath + ".tmp"
    with open(vtmp, "wb") as f:
        f.write(merged)
    os.replace(vtmp, vpath)
    edges = MAP_SIZE - merged.count(0xff)
    meta = {"fingerprint": fp, "map_size": MAP_SIZE, "edges": edges, "ts": time.time()}
    if map_name:
        meta["name"] = map_name
    if install_fp:
        meta["install_fingerprint"] = install_fp
    atomic_json(mpath, meta, indent=2)
    return edges


def cmd_cmin(args):
    import array
    t0 = time.time()
    workers = max(1, min(args.workers, HARD_MAX_WORKERS))
    global BACKEND_KIND
    BACKEND_KIND = backend_kind(args.build, args.mock)
    inputs = _cmin_inputs(args.inp)
    if os.path.isdir(args.out) and any(f.endswith(".wlfz") for f in os.listdir(args.out)):
        if not args.force:
            sys.stderr.write("[cmin] --out %s already has .wlfz files (use --force)\n" % args.out)
            sys.exit(2)
        for f in os.listdir(args.out):
            if f.endswith(".wlfz"):
                os.remove(os.path.join(args.out, f))
    os.makedirs(args.out, exist_ok=True)
    ubsan_halt = bool(args.ubsan_halt)
    write_virgin_dir = getattr(args, "write_virgin", None)

    mix_slots = None
    if getattr(args, "ndebug", False) and not getattr(args, "build_mix", None):
        sys.stderr.write("[cmin] --ndebug requires --build-mix\n")
        sys.exit(2)
    if getattr(args, "build_mix", None):
        try:
            mix_slots = buildmix.parse_build_mix(
                args.build_mix, current_spec(), mock=args.mock)
        except ValueError as e:
            sys.stderr.write("[cmin] --build-mix: %s\n" % e)
            sys.exit(2)

    if mix_slots:
        # companion builds only on request: each one runs every input again,
        # which must not depend on what maps a campaign's --write-virgin
        # directory happens to have
        eval_targets = buildmix.expand_targets(
            mix_slots, include_ndebug=bool(getattr(args, "ndebug", False)),
            fingerprint_fn=build_fingerprint, mock=args.mock)
        if getattr(args, "ndebug", False):
            for slot in mix_slots:
                if slot.ndebug_spec is None:
                    sys.stderr.write("[cmin] --ndebug: %s (%s) has no NDEBUG build, skipped\n"
                                     % (slot.name, slot.build))
        feats = {}                  # idx -> array('I') of namespaced features
        per_build = {}
        skipped = {}
        done = 0
        for bi, tb in enumerate(eval_targets):
            bf, vb, bskip, bdone = _cmin_eval_build(
                inputs, tb["build"], tb["spec"], workers, args.mock,
                ubsan_halt, args.restart_n, edges_only=args.edges_only, label=tb["name"])
            done += bdone
            for k, v in bskip.items():
                skipped["%s:%s" % (tb["name"], k)] = v
            shift = bi << 24
            for idx, arr in bf.items():
                feats.setdefault(idx, array.array("I")).extend(shift | f for f in arr)
            bedges = MAP_SIZE - vb.count(0xff)
            entry = {
                "build": tb["build"], "slot": tb["slot"], "role": tb["role"],
                "usable": len(bf), "edges": bedges, "skipped": bskip,
            }
            if write_virgin_dir:
                vedges = _write_cmin_virgin(
                    write_virgin_dir, tb["name"], tb["fp"], tb["install_fp"], vb)
                entry["virgin_edges"] = vedges
            per_build[tb["name"]] = entry
    else:
        feats, vb, skipped, done = _cmin_eval_build(
            inputs, args.build, current_spec(), workers, args.mock,
            ubsan_halt, args.restart_n, edges_only=args.edges_only)
        per_build = None
        if write_virgin_dir:
            fp = build_fingerprint(current_spec(), mock=args.mock)
            ifp = buildmix.install_fp_for(current_spec(), mock=args.mock)
            _write_cmin_virgin(write_virgin_dir, None, fp, ifp, vb)

    # AFL-cmin style: for every feature (edge, hitcount bucket) remember the
    # smallest input that has it; then walk features rarest-first and keep
    # that input unless an already-kept input covers the feature.
    order = sorted(feats, key=lambda i: (inputs[i][1], inputs[i][0]))
    best, count = {}, {}
    for i in order:
        for f in feats[i]:
            if f not in best:
                best[f] = i
            count[f] = count.get(f, 0) + 1
    covered = set()
    kept = []
    for f in sorted(best, key=lambda f: (count[f], f)):
        if f in covered:
            continue
        i = best[f]
        kept.append(i)
        covered.update(feats[i])
    kept.sort(key=lambda i: inputs[i][0])
    names = set()
    for i in kept:
        src = inputs[i][0]
        fn = os.path.basename(src)
        if fn in names:
            fn = hashlib.sha1(src.encode()).hexdigest()[:8] + "_" + fn
        names.add(fn)
        shutil.copyfile(src, os.path.join(args.out, fn))
    if mix_slots:
        edge_count = sum(v["edges"] for v in per_build.values())
    else:
        edge_count = len(best) if args.edges_only else len({f >> 3 for f in best})
    summary = {"in": len(inputs), "ran": done, "usable": len(feats), "kept": len(kept),
               "edges": edge_count,
               "features": len(best), "edges_only": bool(args.edges_only),
               "kept_features": len(covered), "skipped": skipped,
               "workers": workers, "target": current_spec().label(), "build": args.build,
               "ubsan_nonfatal": not ubsan_halt,
               "elapsed_s": round(time.time() - t0, 1), "out": args.out}
    if per_build is not None:
        summary["by_build"] = per_build
    try:
        atomic_json(os.path.join(args.out, "cmin.json"), summary, indent=2)
    except OSError:
        pass
    if args.json:
        atomic_json(args.json, summary, indent=2)
    print(json.dumps(summary))


# =========================================================================
# merge + report subcommands
# =========================================================================

def cmd_merge(args):
    global BACKEND_KIND
    if getattr(args, "ndebug", False) and not args.build_mix:
        sys.stderr.write("[merge] --ndebug requires --build-mix\n")
        sys.exit(2)
    target_builds = []
    if args.build_mix:
        try:
            slots = buildmix.parse_build_mix(
                args.build_mix, current_spec(), mock=args.mock,
                verify_roots=not args.mock)
        except ValueError as e:
            sys.stderr.write("[merge] --build-mix: %s\n" % e)
            sys.exit(2)
        target_builds = buildmix.expand_targets(
            slots, include_ndebug=True, include_x11=True,
            fingerprint_fn=build_fingerprint, mock=args.mock,
            optional_companions=True)
        if getattr(args, "ndebug", False):
            for tb in target_builds:
                if tb.get("role") == "ndebug":
                    tb["optional"] = False
    elif args.build or args.root or args.compositor or args.mock:
        sp = current_spec()
        target_builds.append({
            "name": None,
            "build": sp.build or ("mock" if args.mock else None),
            "spec": sp,
            "fp": build_fingerprint(sp, mock=args.mock),
            "install_fp": buildmix.install_fp_for(sp, mock=args.mock),
        })

    if args.replay_edges or args.cmin:
        BACKEND_KIND = backend_kind(args.build, args.mock)
        if not target_builds:
            sys.stderr.write("[merge] --replay-edges/--cmin requires --build-mix or --build/--root\n")
            sys.exit(2)

    try:
        rep = merge_mod.merge_campaigns(
            src_dirs=args.src,
            dst_dir=args.out,
            target_builds=target_builds,
            extra_known_dirs=args.known_dir or (),
            replay_edges=bool(args.replay_edges),
            run_cmin=bool(args.cmin),
            edges_only=bool(args.edges_only),
            workers=max(1, min(args.workers, HARD_MAX_WORKERS)),
            restart_n=args.restart_n,
            ubsan_halt=bool(args.ubsan_halt),
            mock=bool(args.mock),
            link_corpus=bool(args.link_corpus),
            force=bool(args.force),
            eval_build_fn=_cmin_eval_build if (args.replay_edges or args.cmin) else None,
            fingerprint_fn=build_fingerprint,
        )
    except ValueError as e:
        sys.stderr.write("[merge] %s\n" % e)
        sys.exit(2)
    if args.json:
        atomic_json(args.json, rep, indent=2)
    print(json.dumps(rep, indent=2))


def cmd_report(args):
    md = report_mod.render_report(args.out, title=args.title, limit=args.limit)
    if args.md:
        tmp = args.md + ".tmp"
        with open(tmp, "w") as f:
            f.write(md)
        os.replace(tmp, args.md)
    else:
        sys.stdout.write(md)


# =========================================================================

def main():
    ap = argparse.ArgumentParser(prog="fuzz.py")
    sub = ap.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run")
    TargetSpec.add_args(r)
    r.add_argument("--workers", type=int, default=4)
    r.add_argument("--duration", type=float, default=3600)
    r.add_argument("--seeds", action="append", default=None,
                   help="seed dir, repeatable (default: seeds/ and targets/TARGET/seeds/)")
    r.add_argument("--out", required=True)
    r.add_argument("--restart-n", dest="restart_n", type=int, default=200)
    r.add_argument("--last-k", dest="last_k", type=int, default=12)
    r.add_argument("--no-cov", action="store_true")
    r.add_argument("--reprime", action="store_true",
                   help="ignore persisted virgin.bin and re-run all seeds")
    r.add_argument("--mock", action="store_true")
    r.add_argument("--rng-seed", dest="rng_seed", type=int, default=None,
                   help="worker w uses Random(seed + w); default from os.urandom")
    r.add_argument("--known", action="append", default=[], metavar="DIR",
                   help="crashes/, hangs/, state/ or ubsan/ dir of an earlier run; its confirmed "
                        "buckets are counted in hits.json but never re-recorded (repeatable)")
    r.add_argument("--ubsan-nonfatal", dest="ubsan_nonfatal", action="store_true",
                   help="UBSan halt_on_error=0; record UBSan sites under <out>/ubsan/")
    r.add_argument("--ctl-weight", dest="ctl_weight", type=int, default=4,
                   help="mutator weight of inserting a target ctl op (0: never)")
    r.add_argument("--ctl-gen-ratio", dest="ctl_gen_ratio", type=float, default=0.0,
                   help="fraction of inserted ctl ops drawn from the target's "
                        "generator instead of its fixed samples")
    r.add_argument("--config-variants", dest="config_variants", action="store_true",
                   help="boot every instance with a random variant from the target "
                        "(sway: config profiles), drawn from --rng-seed and recorded "
                        "in each finding's repro.json and run.sh")
    r.add_argument("--config-variant-workers", dest="config_variant_workers", type=int,
                   default=None, metavar="N",
                   help="with --config-variants: only the last N workers boot variants, "
                        "the others the plain config (default: all)")
    r.add_argument("--x11-workers", dest="x11_workers", type=int, default=None,
                   metavar="N",
                   help="workers 0..N-1 fuzz the target's X11 build (sway: BUILD-xwl, "
                        "Xwayland on) and generate x11 ops; findings record that build. "
                        "Worker 0 primes the corpus, so the X11 seeds run with an X "
                        "server. --config-variant-workers takes the last workers, so the "
                        "two sets don't overlap while their sum <= --workers")
    r.add_argument("--nogesture-workers", dest="nogesture_workers", type=int, default=None,
                   metavar="N",
                   help="the first N odd-numbered workers (never worker 0) run without "
                        "gesture bindings (sway: the `nogestures` config profile, so the "
                        "default `bindgesture swipe:3` bindings don't swallow synthetic "
                        "swipes, and a random variant's `gestures` profile is dropped); "
                        "their findings record the variant")
    r.add_argument("--ipcsub-workers", dest="ipcsub_workers", type=int, default=None,
                   metavar="N",
                   help="run the target's passive IPC event subscriber (sway: ipcsub.py, "
                        "WLFZ_SWAY_IPCSUB) on only N workers, setting it off on the rest "
                        "to cut coverage noise (default: ceil(workers/4), or 0 when the "
                        "target's IPC subscriber env var is set to 0)")
    r.add_argument("--ndebug-workers", dest="ndebug_workers", type=int, default=None,
                   metavar="N",
                   help="N workers fuzz the target's NDEBUG build (sway: BUILD-ndebug, "
                        "built with -Db_ndebug=true as distributions ship it): the N "
                        "before the --config-variant-workers ones, after the "
                        "--x11-workers ones, never worker 0. In single-build mode they "
                        "run without coverage and never add to the corpus; with "
                        "--build-mix each slot's NDEBUG build gets its own <slot>-ndebug "
                        "virgin map and may add rate-capped programs to the shared "
                        "corpus; findings record that build, hits_by_build.json counts "
                        "each bucket's hits per build")
    r.add_argument("--ndebug-max-rate-ratio", dest="ndebug_max_rate_ratio", type=float,
                   default=NDEBUG_CAP_DEFAULT_RATIO, metavar="R",
                   help="with --build-mix and --ndebug-workers, cap NDEBUG workers' "
                        "rolling-hour per-worker corpus additions at R times normal "
                        "workers' per-worker rate (with a small hourly floor per NDEBUG "
                        "worker; 0: uncapped; default %.1f)" % NDEBUG_CAP_DEFAULT_RATIO)
    r.add_argument("--x11-weight", dest="x11_weight", type=int, default=6,
                   help="mutator weight of x11 ops when the target runs an X server "
                        "(sway: an -xwl build or WLFZ_SWAY_XWAYLAND=1); 0: never")
    r.add_argument("--state-checks", dest="state_checks", default="default",
                   help="state invariants to check at the end of each case and after "
                        "it, as findings under <out>/state/: the target's names "
                        "(sway: targets/sway/statecheck.py), comma-separated, or "
                        "default, all, none")
    r.add_argument("--no-exit-reports", dest="exit_reports", action="store_false",
                   help="don't classify what the compositor's sanitizers write while it "
                        "exits on a restart (default: findings under <out>/crashes/, "
                        "kind exit)")
    r.add_argument("--lsan-worker", dest="lsan_worker", action="store_true",
                   help="enable LeakSanitizer (detect_leaks=1) on one worker's fuzzing "
                        "boots so periodic instance restarts report memory leaks under "
                        "<out>/crashes/ (kind leak)")
    r.add_argument("--x11-input", dest="x11_input", action="store_true",
                   help="x11 ops also include input: key/pointer event masks, focus "
                        "with revert modes, keyboard and pointer grabs, pointer warps "
                        "(off: the x11 ops generated before these existed)")
    r.add_argument("--upload-fail-weight", dest="upload_fail_weight", type=int, default=0,
                   help="mutator weight of client buffers that wl_shm accepts but the "
                        "renderer can't upload (16-bit, odd width, tight stride), "
                        "alternated with good ones on each surface role "
                        "(engine/bufgen.py); 0: never")
    r.add_argument("--x11-kill", dest="x11_kill", action="store_true",
                   help="x11 ops also kill the X server (SIGSEGV or SIGKILL, as when "
                        "Xwayland crashes) or its window manager (XKillClient) while "
                        "X windows are mapped; the compositor restarts Xwayland and "
                        "programs go on with new X clients (off: none); also "
                        "XKillClient on the programs' own X clients (xkill)")
    r.add_argument("--x11-struct", dest="x11_struct", action="store_true",
                   help="x11 ops also include window structure sequences: size hints "
                        "with ConfigureRequests, configure storms around map/unmap, "
                        "override-redirect changes, reparenting into and out of other "
                        "clients' windows, XEmbed embedders and tray icons (off: the "
                        "x11 ops generated before these existed)")
    r.add_argument("--x11-xfer", dest="x11_xfer", action="store_true",
                   help="protocol flows (--proto-weight) also stress data transfers "
                        "across Xwayland: X11 selection owners that stall or exit "
                        "mid-INCR, slow Wayland readers, child-window requestors, "
                        "CLIPBOARD and PRIMARY on one window, property changes "
                        "mid-transfer, a source-less drag after X11 focus and two "
                        "seats with data-control readers; each such program checks "
                        "its transfers (`xfercheck`: xfer:short, xfer:noeof, "
                        "xfer:fd_leak_recv, xfer:fd_leak_send, xfer:xwin_leak state "
                        "findings). Off: the flows generated before these existed")
    r.add_argument("--txn-weight", dest="txn_weight", type=int, default=0,
                   help="mutator weight of slow configure acks (engine/txngen.py): a "
                        "toplevel acks late, only its newest configure, never, or "
                        "commits late while the tree changes; the waits past the "
                        "compositor's transaction timeout cost time (default 0: off)")
    r.add_argument("--fast-txn-workers", dest="fast_txn_workers", type=int, default=0,
                   metavar="N",
                   help="run N workers (spread across X11, variant and plain workers) "
                        "with --txn-timeout FAST_TXN_MS and a scaled wait budget, "
                        "keeping the remaining workers at the target default (0: off)")
    r.add_argument("--fast-txn-ms", dest="fast_txn_ms", type=int, default=40,
                   metavar="MS",
                   help="compositor transaction timeout in ms for --fast-txn-workers "
                        "(default 40)")
    r.add_argument("--max-wait-ms", dest="max_wait_ms", type=int, default=None,
                   metavar="MS",
                   help="cap total wait ms per mutated program (default: 600, or "
                        "max(120, 3*txn_timeout) on fast-txn workers)")
    r.add_argument("--proto-weight", dest="proto_weight", type=int, default=0,
                   help="mutator weight of multi-step protocol flows "
                        "(engine/protogen.py): sandboxed clients of a security "
                        "context, touch and pointer drag and drop with icons, tablet "
                        "tool cursors, wl_fixes, screencopy with the cursor overlaid, "
                        "and on X11 workers clipboard and drag and drop across "
                        "Xwayland (default 0: off)")
    r.add_argument("--state-feedback", dest="state_feedback", default="off",
                   choices=("off", "observe", "keep"),
                   help="sample the compositor's state at checkpoints in each program "
                        "(the target's state_features; sway: GET_TREE): observe counts "
                        "distinct states, keep also keeps programs that reach a new one "
                        "(confirmed by a re-run, like new edges)")
    r.add_argument("--state-max-share", dest="state_max_share", type=float, default=0.0,
                   help="with --state-feedback keep, stop keeping programs for a new "
                        "state once they are this share of the corpus (0: no limit)")
    r.add_argument("--state-feedback-workers", dest="state_feedback_workers", type=int,
                   default=None, metavar="N",
                   help="with --state-feedback != off: run state feedback on only the "
                        "first N coverage workers (default: all)")
    r.add_argument("--build-mix", dest="build_mix", action="append", default=None,
                   metavar="NAME=PATH[:BUILD][@WEIGHT],...",
                   help="split workers across named builds in one campaign (shared corpus "
                        "and state feedback, one edge map per binary). Repeatable or "
                        "comma-separated; e.g. giga=/path/giga:asan-input,master=/path/master:asan-input")
    r.add_argument("--build-shares", dest="build_shares", default=None,
                   metavar="NAME=W,...|W1,W2",
                   help="relative worker share per build in --build-mix (default: equal split, "
                        "e.g. 50/50 for two builds; example: giga=2,master=1)")
    r.set_defaults(func=cmd_run)

    t = sub.add_parser("triage")
    t.add_argument("--out", required=True)
    TargetSpec.add_args(t)
    t.add_argument("--ubsan-nonfatal", dest="ubsan_nonfatal", action="store_true")
    t.set_defaults(func=cmd_triage)

    m = sub.add_parser("minimize")
    m.add_argument("crash_dir")
    TargetSpec.add_args(m)
    m.add_argument("--ubsan-nonfatal", dest="ubsan_nonfatal", action="store_true",
                   help="(default: taken from repro.json)")
    m.set_defaults(func=cmd_minimize)

    c = sub.add_parser("cmin", help="corpus minimization preserving edge-bucket coverage")
    c.add_argument("--in", dest="inp", action="append", required=True, metavar="DIR")
    c.add_argument("--out", required=True)
    TargetSpec.add_args(c)
    c.add_argument("--workers", type=int, default=4)
    c.add_argument("--restart-n", dest="restart_n", type=int, default=100)
    c.add_argument("--ubsan-halt", dest="ubsan_halt", action="store_true",
                   help="halting UBSan (default: non-fatal, so overflow-tripping "
                        "inputs are kept by coverage instead of dropped as crashes)")
    c.add_argument("--edges-only", dest="edges_only", action="store_true",
                   help="preserve edge coverage only (ignore hitcount buckets): "
                        "much smaller sets")
    c.add_argument("--build-mix", dest="build_mix", action="append", default=None,
                   metavar="NAME=PATH[:BUILD],...",
                   help="evaluate inputs across all builds in the mix and keep a set "
                        "preserving edge coverage on every build")
    c.add_argument("--ndebug", dest="ndebug", action="store_true",
                   help="with --build-mix: also evaluate each slot's NDEBUG build "
                        "(<slot>-ndebug), so that programs only it needs are kept, "
                        "and write its virgin map; runs every input once more per "
                        "NDEBUG build")
    c.add_argument("--write-virgin", dest="write_virgin", default=None, metavar="DIR",
                   help="also write/merge observed coverage into virgin*.bin+json under DIR")
    c.add_argument("--json", default=None, help="also write the summary here")
    c.add_argument("--force", action="store_true", help="clear .wlfz files in --out first")
    c.add_argument("--mock", action="store_true")
    c.set_defaults(func=cmd_cmin)

    mg = sub.add_parser("merge", help="merge campaign states (corpora, states, edges, findings)")
    mg.add_argument("--src", action="append", required=True, metavar="DIR",
                    help="source campaign dir (containing out/) or out/ dir; repeatable")
    mg.add_argument("--out", required=True, metavar="DIR",
                    help="destination campaign dir (creates seeds-cmin/ and out/)")
    TargetSpec.add_args(mg)
    mg.add_argument("--build-mix", dest="build_mix", action="append", default=None,
                    metavar="NAME=PATH[:BUILD],...",
                    help="target builds whose per-build virgin maps should be populated")
    mg.add_argument("--ndebug", dest="ndebug", action="store_true",
                    help="with --build-mix and --replay-edges/--cmin: also replay/cmin "
                         "each slot's NDEBUG build (<slot>-ndebug) even when no source "
                         "already has an NDEBUG virgin map")
    mg.add_argument("--known-dir", dest="known_dir", action="append", default=[], metavar="DIR",
                    help="extra known bucket dir to copy into <out>/known-extra/")
    mg.add_argument("--replay-edges", dest="replay_edges", action="store_true",
                    help="replay unmatched sources' corpora on target build(s) to re-derive edges")
    mg.add_argument("--cmin", action="store_true",
                    help="also run multi-build cmin on the merged corpus while updating virgin maps")
    mg.add_argument("--edges-only", dest="edges_only", action="store_true",
                    help="with --cmin: minimize for edge coverage only")
    mg.add_argument("--workers", type=int, default=4)
    mg.add_argument("--restart-n", dest="restart_n", type=int, default=100)
    mg.add_argument("--ubsan-halt", dest="ubsan_halt", action="store_true")
    mg.add_argument("--link-corpus", dest="link_corpus", action="store_true",
                    help="hard-link corpus files where possible (falls back to copy)")
    mg.add_argument("--json", default=None, help="also write the merge report JSON here")
    mg.add_argument("--force", action="store_true", help="overwrite non-empty --out")
    mg.add_argument("--mock", action="store_true")
    mg.set_defaults(func=cmd_merge)

    rp = sub.add_parser("report", help="render a Markdown REPORT.md from a campaign out/ dir")
    rp.add_argument("--out", required=True, metavar="DIR", help="campaign out/ dir")
    rp.add_argument("--md", default=None, metavar="FILE", help="write Markdown here (default: stdout)")
    rp.add_argument("--title", default="wl-fuzzer report")
    rp.add_argument("--limit", type=int, default=200)
    rp.set_defaults(func=cmd_report)

    args = ap.parse_args()
    set_spec(TargetSpec.from_args(args))
    os.environ["WLFZ_CTL_WEIGHT"] = str(getattr(args, "ctl_weight", 4))
    os.environ["WLFZ_CTL_GEN_RATIO"] = str(getattr(args, "ctl_gen_ratio", 0.0))
    os.environ["WLFZ_X11_WEIGHT"] = str(getattr(args, "x11_weight", 6))
    os.environ["WLFZ_X11_INPUT"] = "1" if getattr(args, "x11_input", False) else "0"
    os.environ["WLFZ_UPLOAD_FAIL_WEIGHT"] = str(getattr(args, "upload_fail_weight", 0))
    os.environ["WLFZ_X11_KILL"] = "1" if getattr(args, "x11_kill", False) else "0"
    os.environ["WLFZ_X11_STRUCT"] = "1" if getattr(args, "x11_struct", False) else "0"
    os.environ["WLFZ_X11_XFER"] = "1" if getattr(args, "x11_xfer", False) else "0"
    os.environ["WLFZ_TXN_WEIGHT"] = str(getattr(args, "txn_weight", 0))
    os.environ["WLFZ_PROTO_WEIGHT"] = str(getattr(args, "proto_weight", 0))
    os.environ["WLFZ_STATE_FB"] = getattr(args, "state_feedback", "off")
    os.environ["WLFZ_STATE_MAX_SHARE"] = str(getattr(args, "state_max_share", 0.0))
    args.func(args)


if __name__ == "__main__":
    mp.set_start_method("spawn", force=True)
    main()

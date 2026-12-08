#!/usr/bin/env python3
"""BootCrash handling: a compositor crash at boot is recorded under
crashes/<sha1("boot|"+stack_sig)> with config, variant and log; the worker
retries with a fresh variant and only dies after BOOT_CRASH_MAX consecutive
boot crashes."""
import hashlib
import json
import os
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, REPO)

import fuzz  # noqa: E402
from harness.instance import BootCrash, CommandInstance, StartError  # noqa: E402
from harness.targetspec import TargetSpec  # noqa: E402

FAIL = 0


def check(name, cond, detail=""):
    global FAIL
    print(("ok   " if cond else "FAIL ") + name + ("" if cond else "  %s" % (detail,)))
    if not cond:
        FAIL += 1


tmp = tempfile.mkdtemp(prefix="wlfz-bootcrash-")
try:
    # 1) CommandInstance.start raises BootCrash when the compositor aborts on boot
    inst = CommandInstance(
        argv=[sys.executable, "-c", "import os, signal; os.kill(os.getpid(), signal.SIGABRT)"],
        name="fakecomp", sanitized=False, coverage=False, base_dir=tmp)
    got = None
    try:
        inst.start(timeout=5)
    except BootCrash as e:
        got = e
    except StartError as e:
        got = e
    check("instance_raises_bootcrash", isinstance(got, BootCrash), type(got))
    check("bootcrash_has_status",
          isinstance(got, BootCrash) and got.status.get("kind") == "assert",
          getattr(got, "status", None))

    # 2) Worker retries on BootCrash with a fresh variant, records bucket, stays alive
    fuzz.set_spec(TargetSpec(target="sway", build="mock"))
    out = os.path.join(tmp, "out1")
    sh = fuzz._SoloShared()
    sh.counters = sh._c
    w = fuzz.Worker(0, "mock", out, sh, [], False, 200, 12, True,
                    time.time() + 60, rng_seed=1, config_variants=True)
    variants_seen = []
    orig_make = fuzz.make_backend

    class FlakyBootBackend:
        def __init__(self, spec):
            self.spec = spec
            self.coverage = False
            self.replay = False

        def start(self):
            variants_seen.append(self.spec.variant)
            if len(variants_seen) <= 2:
                raise BootCrash(
                    "sway failed to start: AddressSanitizer: SEGV",
                    status={"kind": "asan", "stack_sig": "root_create_scratch|server_init|main",
                            "summary": "AddressSanitizer: SEGV on unknown address",
                            "report": "ERROR: AddressSanitizer: SEGV", "log_tail": "boot err"},
                    config="output HEADLESS-1 mode 1280x800\n",
                    log_tail="sway boot log line\n")

        def stop(self, collect_exit=False):
            return None

    fuzz.make_backend = lambda *a, **kw: FlakyBootBackend(kw["spec"])
    try:
        w.boot(calibrate=True)
    finally:
        fuzz.make_backend = orig_make

    key = hashlib.sha1(b"boot|root_create_scratch|server_init|main").hexdigest()[:12]
    bdir = os.path.join(out, "crashes", key)
    check("retried_and_booted", len(variants_seen) == 3, variants_seen)
    check("picked_fresh_variants", len(set(variants_seen)) >= 2, variants_seen)
    check("boot_crashes_counted", sh._c["boot_crashes"] == 2, sh._c)
    check("bucket_created", os.path.isdir(bdir), os.listdir(os.path.join(out, "crashes")))
    if os.path.isdir(bdir):
        rj = json.load(open(os.path.join(bdir, "repro.json")))
        check("bucket_repro_kind", rj.get("kind") == "boot" and rj.get("confirmed") is True, rj)
        check("bucket_stack_sig", rj.get("stack_sig") == "boot|root_create_scratch|server_init|main", rj)
        check("bucket_has_config", os.path.exists(os.path.join(bdir, "config")))
        check("bucket_has_log", os.path.exists(os.path.join(bdir, "boot.log")))
        check("bucket_has_variant", os.path.exists(os.path.join(bdir, "variant.txt")))
        check("bucket_hits_deduped", sh.hits.get(key) == 2 and sh._c["crashes"] == 1,
              (sh.hits.get(key), sh._c["crashes"]))

    # 3) Worker dies after BOOT_CRASH_MAX consecutive boot crashes
    out2 = os.path.join(tmp, "out2")
    sh2 = fuzz._SoloShared()
    sh2.counters = sh2._c
    w2 = fuzz.Worker(0, "mock", out2, sh2, [], False, 200, 12, True,
                     time.time() + 60, rng_seed=2, config_variants=False)

    class AlwaysCrashBackend:
        def start(self):
            raise BootCrash(
                "sway failed to start",
                status={"kind": "asan", "stack_sig": "bad_init|main",
                        "summary": "AddressSanitizer: SEGV", "report": "", "log_tail": ""},
                config="x\n", log_tail="y\n")

        def stop(self, collect_exit=False):
            return None

    fuzz.make_backend = lambda *a, **kw: AlwaysCrashBackend()
    died = False
    try:
        w2.boot(calibrate=True)
    except BootCrash:
        died = True
    finally:
        fuzz.make_backend = orig_make
    check("dies_after_max_boot_crashes", died and sh2._c["boot_crashes"] == fuzz.BOOT_CRASH_MAX,
          (died, sh2._c["boot_crashes"]))

    # 4) Socket-path length check in Instance.start() falls back to /tmp
    from harness.instance import Instance, StartError, MAX_RUN_DIR_BYTES

    class _DummyInst(Instance):
        def argv(self):
            return ["/nonexistent/wlfz-dummy-comp"]

    deep = os.path.join(tmp, "a" * 40, "b" * 40)
    os.makedirs(deep)
    di = _DummyInst(worker_id=0, base_dir=deep, coverage=False)
    err_msg = ""
    try:
        di.start()
    except StartError as e:
        err_msg = str(e)
    check("socket_path_fallback_to_tmp",
          "no compositor binary" in err_msg and di.run_dir
          and len(di.run_dir.encode()) <= MAX_RUN_DIR_BYTES,
          (err_msg, di.run_dir))
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("FAIL=%d" % FAIL)
sys.exit(1 if FAIL else 0)

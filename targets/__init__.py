"""Compositor targets. targets/<name>/ is a Python package plus a
target.mk for the client build (see client/Makefile and client/src/target.h).

A target package may define:
    Instance        harness.instance.Instance subclass that boots the
                    compositor; without it the engine cannot run the target
    INSTANCE_ARGS   help text for the keyword arguments Instance accepts
    CTL_POLICY      path of the ctl policy the client enforces; the engine
                    keeps inserted ctl commands inside its regexes
    ctl_samples()   ctl commands the mutator may insert
    ctl_gen(rng)    a random ctl command (used with --ctl-gen-ratio)
    instance_variant(rng, ubsan_halt)
                    a random instance variant (a string) for `fuzz.py run
                    --config-variants`; Instance(variant=V) must boot it,
                    and V alone must determine what it changes, so that a
                    crash's recorded variant (TargetSpec.variant, --variant)
                    replays the same instance
    variant_text(V) what variant V changes, as text (copied into crash,
                    hang and ubsan dirs as variant.txt)
    STATE_ENV, state_features(path, prog)
                    for `fuzz.py run --state-feedback`: the client's
                    transport (target_checkpoint) records the compositor's
                    state into the file named by env STATE_ENV, and
                    state_features turns that file, from a run of
                    wlfz.Program prog, into a set of feature strings
    x11_enabled()   whether instances of the spec's build run an X server
                    (the mutator then generates `x11` ops)
    x11_build(B)    the build B with an X server on, for `fuzz.py run
                    --x11-workers`
    ndebug_build(B) the build B compiled with NDEBUG (assertions off, as
                    distributions ship it), for `fuzz.py run
                    --ndebug-workers`
Everything is optional: the "none" target defines nothing.
"""
import importlib
import os

HERE = os.path.dirname(os.path.abspath(__file__))


def names():
    return sorted(n for n in os.listdir(HERE)
                  if os.path.isfile(os.path.join(HERE, n, "__init__.py")))


def load(name):
    if name not in names():
        raise SystemExit("unknown target %r (have: %s)" % (name, ", ".join(names())))
    return importlib.import_module("targets." + name)


def ctl_policy_regexes(target):
    """The target's ctl policy as a list of regex strings (may be empty)."""
    path = getattr(target, "CTL_POLICY", None)
    if not path or not os.path.exists(path):
        return []
    with open(path) as f:
        return [ln.strip() for ln in f if ln.strip() and not ln.startswith("#")]

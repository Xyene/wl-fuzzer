"""Which compositor to run, as given on the command line of every tool
(engine, repro, C repro verification, launcher):

    --target NAME        targets/NAME (default: $WLFZ_TARGET, else "none")
    --build VARIANT      a build variant the target knows (sway: asan,
                         planted, plain)
    --root PREFIX        an installed compositor prefix, instead of --build
    --compositor CMD     run CMD as the compositor with the generic
                         launcher (harness.instance.CommandInstance)
    --client PATH        wlfz-client (default client/build/wlfz-client)
    --variant V          an instance variant the target knows (sway: config
                         profiles, see targets/sway/README.md); the engine's
                         --config-variants picks one per instance and
                         records it here; a target without
                         instance variants rejects it
    --renderer R         the compositor's renderer (sway: pixman, gles2,
                         vulkan; default pixman); a target that cannot
                         switch renderers rejects anything but pixman

A TargetSpec round-trips through JSON so that spawned workers and written
run.sh scripts rebuild the same compositor.
"""

import json
import os
import shlex
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
if REPO not in sys.path:
    sys.path.insert(0, REPO)

import targets  # noqa: E402
from harness.instance import CommandInstance  # noqa: E402

DEFAULT_CLIENT = os.path.join(REPO, "client", "build", "wlfz-client")


class TargetSpec:
    FIELDS = ("target", "build", "root", "compositor", "client", "variant", "libinput_uinput",
              "txn_timeout", "renderer")
    DEFAULT_RENDERER = "pixman"

    def __init__(self, target=None, build=None, root=None, compositor=None, client=None,
                 variant=None, libinput_uinput=False, txn_timeout=None, renderer=None):
        self.target = target or os.environ.get("WLFZ_TARGET") or "none"
        self.build = build
        self.root = root
        self.compositor = compositor
        self.client = client or DEFAULT_CLIENT
        self.variant = variant or None
        self.libinput_uinput = bool(libinput_uinput)
        self.txn_timeout = int(txn_timeout) if txn_timeout is not None else None
        # None: the default (pixman), which every target runs
        self.renderer = renderer if renderer and renderer != self.DEFAULT_RENDERER else None
        if self.variant:
            if self.compositor:
                raise SystemExit("--variant needs a target launcher, not --compositor")
            if not self.has_variants():
                raise SystemExit("--variant: target %r has no instance variants "
                                 "(instance_variant)" % self.target)
        if self.libinput_uinput:
            if self.compositor:
                raise SystemExit("--libinput-uinput needs a target launcher, not --compositor")
            if not getattr(self.module(), "HAS_LIBINPUT_UINPUT", False):
                raise SystemExit("--libinput-uinput: target %r does not support uinput libinput "
                                 "devices" % self.target)
        if self.txn_timeout is not None:
            if self.txn_timeout <= 0:
                raise SystemExit("--txn-timeout must be > 0 (got %d)" % self.txn_timeout)
            if self.compositor:
                raise SystemExit("--txn-timeout needs a target launcher, not --compositor")
            if not getattr(self.module(), "HAS_TXN_TIMEOUT", False):
                raise SystemExit("--txn-timeout: target %r does not support a configurable "
                                 "transaction timeout" % self.target)
        if self.renderer is not None:
            if self.compositor:
                raise SystemExit("--renderer needs a target launcher, not --compositor")
            known = getattr(self.module(), "RENDERERS", ())
            if self.renderer not in known:
                raise SystemExit("--renderer: target %r supports %s, not %r" % (
                    self.target, ", ".join(known) or self.DEFAULT_RENDERER, self.renderer))

    def has_variants(self):
        """True when the target boots instance variants: it defines
        instance_variant and its Instance takes variant= (see
        targets/__init__.py). --compositor instances have none."""
        return not self.compositor and hasattr(self.module(), "instance_variant")

    @staticmethod
    def add_args(ap, build_default=None):
        ap.add_argument("--target", default=None, help="targets/NAME (default $WLFZ_TARGET or none)")
        ap.add_argument("--build", default=build_default,
                        help="build variant known to the target")
        ap.add_argument("--root", default=None, help="installed compositor prefix")
        ap.add_argument("--compositor", default=None,
                        help="command line of a compositor to run with the generic launcher")
        ap.add_argument("--client", default=None, help="wlfz-client binary")
        ap.add_argument("--variant", default=None,
                        help="instance variant known to the target (e.g. sway config profiles)")
        ap.add_argument("--libinput-uinput", action="store_true", default=False,
                        help="enable wlroots libinput backend with simulated uinput devices "
                             "(requires /dev/uinput)")
        ap.add_argument("--txn-timeout", dest="txn_timeout", type=int, default=None, metavar="MS",
                        help="compositor transaction timeout in ms (e.g. sway -Dtxn-timeout=MS)")
        ap.add_argument("--renderer", default=None, metavar="NAME",
                        help="compositor renderer (sway: pixman, gles2, vulkan; default pixman)")

    @classmethod
    def from_args(cls, a):
        return cls(**{k: getattr(a, k, None) for k in cls.FIELDS})

    def to_json(self):
        d = {k: getattr(self, k) for k in self.FIELDS}
        if not d.get("libinput_uinput"):
            d.pop("libinput_uinput", None)
        if d.get("txn_timeout") is None:
            d.pop("txn_timeout", None)
        if d.get("renderer") is None:
            d.pop("renderer", None)
        return json.dumps(d, sort_keys=True)

    @classmethod
    def from_json(cls, s):
        return cls(**json.loads(s))

    def module(self):
        return targets.load(self.target)

    def label(self):
        """Short description for logs and crash metadata."""
        if self.compositor:
            return "%s:%s" % (self.target, os.path.basename(shlex.split(self.compositor)[0]))
        return "%s:%s" % (self.target, self.root or self.build or "default")

    def cli_args(self):
        """Arguments that recreate this spec on another tool's command line."""
        out = ["--target", self.target]
        for k in ("build", "root", "compositor", "variant"):
            v = getattr(self, k)
            if v:
                out += ["--" + k, v]
        if self.libinput_uinput:
            out.append("--libinput-uinput")
        if self.txn_timeout is not None:
            out += ["--txn-timeout", str(self.txn_timeout)]
        if self.renderer is not None:
            out += ["--renderer", self.renderer]
        if self.client != DEFAULT_CLIENT:
            out += ["--client", self.client]
        return out

    def client_target(self):
        """The target the client binary was built for (its build/target-*
        stamp), or None if unknown."""
        d = os.path.dirname(os.path.abspath(self.client))
        for f in sorted(os.listdir(d)) if os.path.isdir(d) else []:
            if f.startswith("target-"):
                return f[len("target-"):]
        return None

    def renderer_name(self):
        """The renderer instances of this spec run (the default included)."""
        return self.renderer or self.DEFAULT_RENDERER

    def with_variant(self, variant):
        """A copy of this spec with another instance variant."""
        d = {k: getattr(self, k) for k in self.FIELDS}
        d["variant"] = variant
        return TargetSpec(**d)

    def with_txn_timeout(self, txn_timeout):
        """A copy of this spec with another transaction timeout (ms or None)."""
        d = {k: getattr(self, k) for k in self.FIELDS}
        d["txn_timeout"] = txn_timeout
        return TargetSpec(**d)

    def with_build(self, build, root=None):
        """A copy of this spec with another build name and/or install root."""
        d = {k: getattr(self, k) for k in self.FIELDS}
        d["build"] = build
        d["root"] = root
        return TargetSpec(**d)

    def instance(self, worker_id=0, coverage=True, **kw):
        if self.compositor:
            return CommandInstance(shlex.split(self.compositor), worker_id=worker_id,
                                   coverage=coverage, **kw)
        Inst = getattr(self.module(), "Instance", None)
        if Inst is None:
            raise SystemExit("target %r has no launcher; pass --compositor CMD" % self.target)
        if self.build:
            kw["build"] = self.build
        if self.root:
            kw["root"] = self.root
        if self.variant:
            kw["variant"] = self.variant
        if self.libinput_uinput:
            kw["libinput_uinput"] = True
        if self.txn_timeout is not None:
            kw["txn_timeout"] = self.txn_timeout
        if self.renderer is not None:
            kw["renderer"] = self.renderer
        return Inst(worker_id=worker_id, coverage=coverage, **kw)

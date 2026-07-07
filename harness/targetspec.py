"""Which compositor to run, as given on the command line of every tool
(engine, repro, C repro verification, launcher):

    --target NAME        targets/NAME (default: $WLFZ_TARGET, else "none")
    --build VARIANT      a build variant the target knows (sway: asan,
                         planted, plain)
    --root PREFIX        an installed compositor prefix, instead of --build
    --compositor CMD     run CMD as the compositor with the generic
                         launcher (harness.instance.CommandInstance)
    --client PATH        wlfz-client (default client/build/wlfz-client)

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
    FIELDS = ("target", "build", "root", "compositor", "client")

    def __init__(self, target=None, build=None, root=None, compositor=None, client=None):
        self.target = target or os.environ.get("WLFZ_TARGET") or "none"
        self.build = build
        self.root = root
        self.compositor = compositor
        self.client = client or DEFAULT_CLIENT

    @staticmethod
    def add_args(ap, build_default=None):
        ap.add_argument("--target", default=None, help="targets/NAME (default $WLFZ_TARGET or none)")
        ap.add_argument("--build", default=build_default,
                        help="build variant known to the target")
        ap.add_argument("--root", default=None, help="installed compositor prefix")
        ap.add_argument("--compositor", default=None,
                        help="command line of a compositor to run with the generic launcher")
        ap.add_argument("--client", default=None, help="wlfz-client binary")

    @classmethod
    def from_args(cls, a):
        return cls(**{k: getattr(a, k, None) for k in cls.FIELDS})

    def to_json(self):
        return json.dumps({k: getattr(self, k) for k in self.FIELDS}, sort_keys=True)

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
        for k in ("build", "root", "compositor"):
            v = getattr(self, k)
            if v:
                out += ["--" + k, v]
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
        return Inst(worker_id=worker_id, coverage=coverage, **kw)

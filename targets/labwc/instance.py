"""labwc under test: headless wlroots backend, pixman renderer, the config
in config/ (rc.xml, menu.xml), readiness and liveness over Wayland.

Builds come from targets/labwc/build.sh, which installs each variant to
$WLFZ_LABWC_BUILDS/inst-VARIANT/opt/labwc (default targets/labwc/build/):
    asan[-NAME]   ASan + UBSan + trace-pc coverage
    plain[-NAME]  no sanitizers or coverage, for triage
NAME tells builds against different wlroots trees apart (e.g. asan-merge).
A build may also be given as root=PATH (an installed prefix).
"""

import json
import os
import shutil

from harness import classify
from harness.instance import Instance

HERE = os.path.dirname(os.path.abspath(__file__))
BUILD_DIR = os.environ.get("WLFZ_LABWC_BUILDS", os.path.join(HERE, "build"))
CONFIG_DIR = os.path.join(HERE, "config")

# labwc's sources are copied to labwc-src/ by build.sh, with wlroots as its
# subproject, and builds in src-VARIANT/build, so frames look like
# ../labwc-src/src/view.c or ../labwc-src/subprojects/wlroots/types/...
# for every variant (wlroots is linked statically into bin/labwc).
RULES = classify.Rules(
    name="labwc",
    ours=r"(labwc-src/|subprojects/wlroots/|/wlroots/|libwlroots|bin/labwc\+)",
    strip_prefixes=("labwc-src/",),
    hang_summary="no wl_display.sync reply within settle timeout",
)


def build_root(build):
    return os.path.join(BUILD_DIR, "inst-" + build, "opt", "labwc")


def build_info(root):
    """share/wlfz/build.json written by build.sh, or {}."""
    try:
        with open(os.path.join(root, "share", "wlfz", "build.json")) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


class LabwcInstance(Instance):
    name = "labwc"
    rules = RULES
    log_name = "labwc.log"
    env_strip = ("LABWC_PID", "LABWC_VER", "XDG_CONFIG_HOME", "XDG_CONFIG_DIRS")

    def __init__(self, worker_id=0, build="asan", root=None, coverage=True, **kw):
        if root is None:
            if build.split("-", 1)[0] not in ("asan", "plain"):
                raise ValueError("unknown build %r (asan[-NAME] or plain[-NAME])" % build)
            root = build_root(build)
            kw.setdefault("sanitized", not build.startswith("plain"))
        else:
            info = build_info(root)
            kw.setdefault("sanitized", not info.get("variant", "asan").startswith("plain"))
        super().__init__(worker_id=worker_id, root=root, coverage=coverage, **kw)
        self.build = build

    def argv(self):
        return [os.path.join(self.root, "bin/labwc"), "-C", os.path.join(self.dir, "config")] + \
            (["-d"] if self.debug_log else [])

    def setup(self, env):
        conf = os.path.join(self.dir, "config")
        os.mkdir(conf)
        for n in ("rc.xml", "menu.xml"):
            shutil.copy(os.path.join(CONFIG_DIR, n), os.path.join(conf, n))
        env.update({
            "WLR_BACKENDS": "headless",
            "WLR_RENDERER": "pixman",
            "WLR_LIBINPUT_NO_DEVICES": "1",
            # never run dbus-update-activation-environment / systemctl
            "LABWC_UPDATE_ACTIVATION_ENV": "0",
            # no /etc/xdg/labwc themes, menus or environment files
            "XDG_CONFIG_HOME": os.path.join(self.dir, "xdg"),
            "XDG_CONFIG_DIRS": os.path.join(self.dir, "xdg"),
        })

    def lib_path(self):
        return [os.path.join(self.root, "lib/x86_64-linux-gnu"), os.path.join(self.root, "lib")]

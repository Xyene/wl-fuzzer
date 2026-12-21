#!/usr/bin/env python3
"""Renderer spec option (--renderer pixman|gles2|vulkan): TargetSpec
round-trip, the sway instance's environment, and a mock campaign that
records the renderer in repro.json, run.sh, execs_by_build and
hits_by_build."""
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, REPO)

FAIL = 0


def check(n, c, detail=""):
    global FAIL
    print(("ok   " if c else "FAIL ") + n + ("" if c else "  " + str(detail)))
    if not c:
        FAIL += 1


from harness.targetspec import TargetSpec  # noqa: E402
from targets.sway import instance as sway_instance  # noqa: E402
from targets.sway.instance import SwayInstance  # noqa: E402

# 1. TargetSpec: the default (pixman, given or not) is left out
for given in (None, "pixman"):
    s = TargetSpec(target="sway", build="asan-input", renderer=given)
    check("spec_default_omits_renderer_%s" % given,
          s.renderer is None and "renderer" not in json.loads(s.to_json())
          and "--renderer" not in s.cli_args() and s.renderer_name() == "pixman",
          (s.to_json(), s.cli_args()))

s_gl = TargetSpec(target="sway", build="asan-input", renderer="gles2")
j = json.loads(s_gl.to_json())
check("spec_json_roundtrip", j.get("renderer") == "gles2"
      and TargetSpec.from_json(s_gl.to_json()).renderer == "gles2", j)
check("spec_cli_args", s_gl.cli_args()[-2:] == ["--renderer", "gles2"], s_gl.cli_args())
check("spec_with_variant_keeps_renderer", s_gl.with_variant("gaps").renderer == "gles2")
check("spec_with_txn_keeps_renderer", s_gl.with_txn_timeout(40).renderer == "gles2")

for bad in (dict(target="none", renderer="gles2"), dict(target="labwc", renderer="vulkan"),
            dict(target="sway", renderer="softpipe"),
            dict(target="sway", compositor="sway", renderer="gles2")):
    rejected = False
    try:
        TargetSpec(**bad)
    except SystemExit:
        rejected = True
    check("spec_rejects_%s" % "_".join(str(v) for v in bad.values()), rejected)
check("spec_none_accepts_pixman", TargetSpec(target="none", renderer="pixman").renderer is None)

# 2. SwayInstance environment
tmp = tempfile.mkdtemp(prefix="wlfz-renderer-")
try:
    root = os.path.join(tmp, "root")
    os.makedirs(root)

    def env_for(renderer, worker_id=0, initial_env=None, **environ):
        inst = SwayInstance(worker_id=worker_id, build="asan-input", root=root, renderer=renderer)
        inst.dir = tempfile.mkdtemp(dir=tmp)
        old = {k: os.environ.get(k) for k in environ}
        os.environ.update(environ)
        try:
            libs = inst.lib_path()
            env = dict(initial_env or {})
            inst.setup(env)
        finally:
            for k, v in old.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        return inst, env, libs

    _, env, libs = env_for(None)
    check("pixman_env", env.get("WLR_RENDERER") == "pixman"
          and not any(k in env for k in ("WLR_RENDER_DRM_DEVICE", "WLR_RENDERER_FORCE_SOFTWARE",
                                         "VK_DRIVER_FILES", "MESA_SHADER_CACHE_DIR",
                                         "MESA_SHADER_CACHE_MAX_SIZE", "LSAN_OPTIONS")), env)
    check("pixman_lib_path", not any(p.endswith("drm-system") for p in libs), libs)

    cache = os.path.join(tmp, "cache")
    inst, env, libs = env_for("vulkan", worker_id=0,
                              initial_env={"WLR_RENDER_DRM_DEVICE": "/dev/dri/renderD128"},
                              WLFZ_SWAY_RENDER_DEVICE="/dev/dri/renderD129",
                              WLFZ_SWAY_VK_DRIVER_FILES="",
                              WLFZ_MESA_SHADER_CACHE_DIR=cache)
    w0_cache = os.path.join(cache, "w0")
    check("vulkan_lavapipe_env", env.get("WLR_RENDERER") == "vulkan"
          and env.get("WLR_RENDERER_FORCE_SOFTWARE") == "1"
          and env.get("VK_DRIVER_FILES") == sway_instance.DEFAULT_VK_DRIVER_FILES
          and "WLR_RENDER_DRM_DEVICE" not in env
          and env.get("MESA_SHADER_CACHE_DIR") == w0_cache and os.path.isdir(w0_cache)
          and env.get("MESA_SHADER_CACHE_MAX_SIZE") == "64M", env)
    _, env2, _ = env_for("vulkan", worker_id=2,
                         WLFZ_SWAY_VK_DRIVER_FILES="/custom/lvp.json",
                         WLFZ_MESA_SHADER_CACHE_DIR=cache)
    check("vulkan_vk_driver_override_and_cache_isolation",
          env2.get("VK_DRIVER_FILES") == "/custom/lvp.json"
          and env2.get("MESA_SHADER_CACHE_DIR") == os.path.join(cache, "w2")
          and env2.get("MESA_SHADER_CACHE_DIR") != env.get("MESA_SHADER_CACHE_DIR"), env2)
    check("gpu_lsan_supp", env.get("LSAN_OPTIONS") == "suppressions=" + sway_instance.GPU_LSAN_SUPP
          and os.path.exists(sway_instance.GPU_LSAN_SUPP), env.get("LSAN_OPTIONS"))
    check("gpu_lib_path_first", libs[0] == os.path.join(inst.dir, "drm-system")
          and os.path.isdir(libs[0]), libs)
    _, env, _ = env_for("gles2", worker_id=1,
                        initial_env={"WLR_RENDERER_FORCE_SOFTWARE": "1"},
                        WLFZ_SWAY_RENDER_DEVICE="/dev/dri/renderD129",
                        WLFZ_MESA_SHADER_CACHE_DIR=cache)
    check("gles2_env_override", env.get("WLR_RENDERER") == "gles2"
          and env.get("WLR_RENDER_DRM_DEVICE") == "/dev/dri/renderD129"
          and "WLR_RENDERER_FORCE_SOFTWARE" not in env
          and "VK_DRIVER_FILES" not in env
          and env.get("MESA_SHADER_CACHE_DIR") == os.path.join(cache, "w1"), env)
    _, env, _ = env_for("gles2", worker_id=1, WLFZ_SWAY_RENDER_DEVICE="",
                        WLFZ_MESA_SHADER_CACHE_DIR="")
    check("gpu_env_defaults", env.get("WLR_RENDER_DRM_DEVICE") == sway_instance.DEFAULT_RENDER_DEVICE
          and env.get("MESA_SHADER_CACHE_DIR") == os.path.join(
              tempfile.gettempdir(), "wlfz-mesa-shader-cache", "w1"), env)
    try:
        SwayInstance(build="asan-input", root=root, renderer="softpipe")
        check("instance_rejects_unknown", False)
    except ValueError:
        check("instance_rejects_unknown", True)
    inst = s_gl.instance(worker_id=3, coverage=False)
    check("spec_instance_renderer", inst.renderer == "gles2", inst.renderer)

    # 3. Mock campaign: repro.json, run.sh, stats.json, hits_by_build.json
    seeds = os.path.join(tmp, "seeds")
    os.makedirs(seeds)
    p1 = ["# wlfz v1", "connect c0", "bind c0 comp wl_compositor 6", "bind c0 wm xdg_wm_base 5",
          "req comp.create_surface new:surf", "req wm.get_xdg_surface new:xs o:surf",
          "req xs.get_toplevel new:tl", 'req tl.set_title s:"WLFZ_PLANTED_P1"', "req surf.commit"]
    open(os.path.join(seeds, "p1.wlfz"), "w").write("\n".join(p1) + "\n")
    out = os.path.join(tmp, "out")
    cmd = [sys.executable, "-I", os.path.join(HERE, "fuzz.py"), "run", "--target", "sway",
           "--build", "mock", "--mock", "--workers", "2", "--renderer", "gles2",
           "--duration", "8", "--seeds", seeds, "--out", out, "--restart-n", "20",
           "--rng-seed", "7"]
    r = subprocess.run(cmd, capture_output=True, text=True)
    check("mock_run_ok", r.returncode == 0, r.stderr[-1000:])
    check("engine_logs_renderer", "renderer=gles2" in r.stderr, r.stderr[-500:])
    cd = os.path.join(out, "crashes")
    dirs = [os.path.join(cd, d) for d in sorted(os.listdir(cd))] if os.path.isdir(cd) else []
    check("mock_crash_found", bool(dirs))
    for d in dirs:
        rj = json.load(open(os.path.join(d, "repro.json")))
        sh = open(os.path.join(d, "run.sh")).read()
        check("repro_records_renderer",
              rj.get("renderer") == "gles2" and rj["target_spec"].get("renderer") == "gles2", rj)
        check("run_sh_has_renderer", "--renderer gles2" in sh, sh)
    st = json.load(open(os.path.join(out, "stats.json")))
    check("stats_renderer", st.get("renderer") == "gles2", st.get("renderer"))
    check("stats_execs_by_build", set(st.get("execs_by_build") or {}) == {"mock+gles2"},
          st.get("execs_by_build"))
    hb = json.load(open(os.path.join(out, "hits_by_build.json")))
    check("hits_by_build_renderer", hb and all(set(v) == {"mock+gles2"} for v in hb.values()), hb)

    # 4. GPU model globals: gles2 gets dmabuf+syncobj, vulkan (lavapipe) gets
    #    color_manager, pixman gets none of them
    import fuzz
    from model import Model
    mini = {
        "interfaces": {
            "wl_compositor": {"version": 6, "requests": [], "events": []},
            "zwp_linux_dmabuf_v1": {"version": 6, "requests": [], "events": []},
            "wp_linux_drm_syncobj_manager_v1": {"version": 1, "requests": [], "events": []},
            "wp_color_manager_v1": {"version": 3, "requests": [], "events": []},
        },
        "globals": {"wl_compositor": 6},
    }
    m_pix, m_gl, m_vk = Model(mini), Model(mini), Model(mini)
    fuzz.apply_renderer_globals(m_pix, TargetSpec(target="sway", build="asan-input"))
    fuzz.apply_renderer_globals(m_gl, TargetSpec(target="sway", build="asan-input", renderer="gles2"))
    fuzz.apply_renderer_globals(m_vk, TargetSpec(target="sway", build="asan-input", renderer="vulkan"))
    check("renderer_globals_pixman", set(m_pix.globals) == {"wl_compositor"}, m_pix.globals)
    check("renderer_globals_gles2",
          m_gl.globals.get("zwp_linux_dmabuf_v1") == 5
          and m_gl.globals.get("wp_linux_drm_syncobj_manager_v1") == 1
          and "wp_color_manager_v1" not in m_gl.globals, m_gl.globals)
    check("renderer_globals_vulkan",
          "zwp_linux_dmabuf_v1" not in m_vk.globals
          and "wp_linux_drm_syncobj_manager_v1" not in m_vk.globals
          and m_vk.globals.get("wp_color_manager_v1") == 2, m_vk.globals)

    # 5) reqstats persistence across renderer phase switches (pixman -> gles2 -> pixman)
    out_ph = os.path.join(tmp, "out-phases")
    for ph_i, rend in enumerate(("pixman", "gles2", "pixman")):
        cmd_ph = [sys.executable, "-I", os.path.join(HERE, "fuzz.py"), "run",
                  "--target", "sway", "--build", "mock", "--mock", "--workers", "1",
                  "--duration", "4", "--seeds", seeds, "--out", out_ph, "--restart-n", "50",
                  "--rng-seed", str(10 + ph_i), "--renderer", rend]
        r_ph = subprocess.run(cmd_ph, capture_output=True, text=True)
        check("reqstats_phase_%d_%s_rc0" % (ph_i, rend), r_ph.returncode == 0, r_ph.stderr[-300:])
        if ph_i == 0:
            rq0 = json.load(open(os.path.join(out_ph, "reqstats.json")))
            p0_progs = rq0["by_build"]["mock"]["programs"]
        elif ph_i == 1:
            rq1 = json.load(open(os.path.join(out_ph, "reqstats.json")))
            check("reqstats_phase_gles2_keeps_pixman",
                  "mock" in rq1.get("by_build", {}) and
                  "mock+gles2" in rq1.get("by_build", {}) and
                  rq1["by_build"]["mock"]["programs"] == p0_progs and
                  rq1["by_build"]["mock+gles2"]["programs"] > 0 and
                  rq1["by_build"]["mock+gles2"]["renderer"] == "gles2",
                  rq1.get("by_build"))
            g1_progs = rq1["by_build"]["mock+gles2"]["programs"]
        else:
            rq2 = json.load(open(os.path.join(out_ph, "reqstats.json")))
            check("reqstats_phase_pixman2_accumulates_and_keeps_gles2",
                  rq2["by_build"]["mock"]["programs"] > p0_progs and
                  rq2["by_build"]["mock+gles2"]["programs"] == g1_progs and
                  os.path.exists(os.path.join(out_ph, rq2["by_build"]["mock"]["file"])) and
                  os.path.exists(os.path.join(out_ph, rq2["by_build"]["mock+gles2"]["file"])),
                  rq2.get("by_build"))
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("\nFAILS:", FAIL)
sys.exit(1 if FAIL else 0)

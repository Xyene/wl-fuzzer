# Seed generator library for wlfz v1 programs.
import os, json

KEYMAP_SIZE = None  # filled from client docs; see gen.py

GV = {  # iface -> (short, advertised version)
    "wl_compositor": ("comp", 6), "wl_subcompositor": ("subc", 1),
    "wl_shm": ("shm", 2), "wl_seat": ("seat", 9), "wl_output": ("out", 4),
    "wl_data_device_manager": ("ddm", 3), "wl_fixes": ("fixes", 1),
    "xdg_wm_base": ("wm", 5), "zwlr_layer_shell_v1": ("layer", 5),
    "ext_session_lock_manager_v1": ("slm", 1),
    "ext_image_copy_capture_manager_v1": ("icc", 1),
    "ext_output_image_capture_source_manager_v1": ("oics", 1),
    "ext_foreign_toplevel_image_capture_source_manager_v1": ("tics", 1),
    "ext_foreign_toplevel_list_v1": ("eftl", 1),
    "ext_workspace_manager_v1": ("ews", 1),
    "ext_data_control_manager_v1": ("edc", 1),
    "ext_idle_notifier_v1": ("idlen", 2),
    "ext_transient_seat_manager_v1": ("tseat", 1),
    "wp_viewporter": ("vpr", 1), "wp_presentation": ("pres", 2),
    "wp_fractional_scale_manager_v1": ("frac", 1),
    "wp_cursor_shape_manager_v1": ("cshape", 2),
    "wp_content_type_manager_v1": ("ctype", 1),
    "wp_tearing_control_manager_v1": ("tear", 1),
    "wp_alpha_modifier_v1": ("alpha", 1),
    "wp_single_pixel_buffer_manager_v1": ("spb", 1),
    "wp_security_context_manager_v1": ("secctx", 1),
    "wp_color_representation_manager_v1": ("crep", 1),
    "xdg_activation_v1": ("act", 1),
    "xdg_toplevel_tag_manager_v1": ("tag", 1),
    "zxdg_decoration_manager_v1": ("deco", 2),
    "org_kde_kwin_server_decoration_manager": ("kdeco", 1),
    "zxdg_output_manager_v1": ("xout", 3),
    "zxdg_exporter_v1": ("exp1", 1), "zxdg_importer_v1": ("imp1", 1),
    "zxdg_exporter_v2": ("exp2", 1), "zxdg_importer_v2": ("imp2", 1),
    "zwp_text_input_manager_v3": ("tim", 1),
    "zwp_input_method_manager_v2": ("imm", 1),
    "zwp_virtual_keyboard_manager_v1": ("vkm", 1),
    "zwlr_virtual_pointer_manager_v1": ("vpm", 2),
    "zwp_pointer_constraints_v1": ("pcon", 1),
    "zwp_relative_pointer_manager_v1": ("relp", 1),
    "zwp_pointer_gestures_v1": ("gest", 3),
    "zwp_tablet_manager_v2": ("tab", 1),
    "zwp_keyboard_shortcuts_inhibit_manager_v1": ("ksi", 1),
    "zwp_idle_inhibit_manager_v1": ("iinh", 1),
    "zwp_primary_selection_device_manager_v1": ("psm", 1),
    "zwlr_data_control_manager_v1": ("wdc", 2),
    "zwlr_foreign_toplevel_manager_v1": ("wftm", 3),
    "zwlr_gamma_control_manager_v1": ("gamma", 1),
    "zwlr_output_manager_v1": ("opm", 4),
    "zwlr_output_power_manager_v1": ("opow", 1),
    "zwlr_screencopy_manager_v1": ("scopy", 3),
    "zwlr_export_dmabuf_manager_v1": ("edma", 1),
}
SHORT2IFACE = {v[0]: k for k, v in GV.items()}

BTN_LEFT, BTN_RIGHT = 272, 273
ARGB, XRGB = 0, 1

ALL = {}


class P:
    """One .wlfz program."""

    def __init__(self, kind, name, desc, expect=(), persistent=None,
                 allow_errors=False, notes=None):
        assert kind in ("valid", "invalid")
        self.kind, self.name, self.desc = kind, name, desc
        self.expect = list(expect)          # "iface.event" or "obj.event"
        self.persistent = persistent        # str describing leftover state
        self.allow_errors = allow_errors
        self.notes = notes
        self.L = []
        self.bound = {}                      # (c, iface, idx) -> name
        self.connected = set()
        self.ponged = set()
        self.ifaces = set()
        ALL[name] = self

    # ---- primitives
    def o(self, *lines):
        for l in lines:
            self.L.append(l)
        return self

    def c(self, *lines):
        for l in lines:
            self.L.append("# " + l)

    def connect(self, c):
        if c not in self.connected:
            self.L.append(f"connect {c}")
            self.connected.add(c)

    def disconnect(self, c):
        self.L.append(f"disconnect {c}")
        self.connected.discard(c)
        for k in [k for k in self.bound if k[0] == c]:
            del self.bound[k]

    def rt(self, c, n=1):
        for _ in range(n):
            self.L.append(f"roundtrip {c}")

    def wait(self, ms):
        self.L.append(f"wait {ms}")

    def ctl(self, cmd):
        self.L.append(f'ctl "{cmd}"')

    def g(self, c, short, idx=0, ver=None, bang=False, name=None):
        """Bind (once) and return the bound name."""
        iface = SHORT2IFACE[short]
        key = (c, iface, idx)
        if key in self.bound and name is None:
            return self.bound[key]
        self.connect(c)
        v = GV[iface][1] if ver is None else ver
        nm = name or (f"{c}_{short}" + (str(idx) if idx else ""))
        at = f"@{idx}" if idx else ""
        self.L.append(f"bind{'!' if bang else ''} {c} {nm} {iface}{at} {v}")
        self.bound[key] = nm
        self.ifaces.add(iface)
        return nm

    def r(self, s):
        self.L.append("req " + s)

    def raw(self, s):
        self.L.append("rawreq " + s)

    # ---- macros
    def shm_buffer(self, c, n, w, h, fill="80", fmt=XRGB, stride=None,
                   pool_extra=0):
        shm = self.g(c, "shm")
        stride = stride or w * 4
        size = stride * h + pool_extra
        self.r(f"{shm}.create_pool new:{n}_pool h:shm:{size}:{fill} i:{size}")
        self.r(f"{n}_pool.create_buffer new:{n} i:0 i:{w} i:{h} i:{stride} u:{fmt}")
        return n

    def surface(self, c, n):
        comp = self.g(c, "comp")
        self.r(f"{comp}.create_surface new:{n}")
        return n

    def attach(self, s, buf, w=None, h=None, commit=True):
        self.r(f"{s}.attach o:{buf} i:0 i:0")
        if w:
            self.r(f"{s}.damage_buffer i:0 i:0 i:{w} i:{h}")
        if commit:
            self.r(f"{s}.commit")

    def ack(self, xs):
        self.r(f"{xs}.ack_configure u:$ev:{xs}.configure.0")

    def toplevel(self, c, n, w=200, h=150, title=None, app_id=None,
                 fill="80", parent=None, scale=None, mapit=True,
                 pre_commit=None, deco=False, cover=False):
        """Create xdg toplevel n (objects: n, n_xs, n_t, n_buf)."""
        wm = self.g(c, "wm")
        self.surface(c, n)
        self.r(f"{wm}.get_xdg_surface new:{n}_xs o:{n}")
        self.r(f"{n}_xs.get_toplevel new:{n}_t")
        self.r(f'{n}_t.set_title s:"{title or "wlfz " + n}"')
        self.r(f'{n}_t.set_app_id s:"{app_id or "wlfz." + n}"')
        if parent:
            self.r(f"{n}_t.set_parent o:{parent}_t")
        if deco:
            d = self.g(c, "deco")
            self.r(f"{d}.get_toplevel_decoration new:{n}_deco o:{n}_t")
            self.r(f"{n}_deco.set_mode u:2")
        if pre_commit:
            pre_commit()
        self.r(f"{n}.commit")
        self.rt(c)
        if c not in self.ponged:
            self.ponged.add(c)
            self.r(f"{wm}.pong u:$ev:{wm}.ping.0")
        self.ack(f"{n}_xs")
        if cover:
            # a tiling compositor may center a smaller buffer in its tile; a full-output one is
            # clipped at the tile origin instead, so pointer targets always hit
            w, h = 1280, 800
        if mapit:
            self.map_buf(c, n, w, h, fill, scale)
        return n

    def fill_tile(self, c, n):
        """Attach a buffer sized from the last xdg_toplevel.configure so the
        surface covers its whole tile (pointer targets then always hit it)."""
        shm = self.g(c, "shm")
        self.r(f"{shm}.create_pool new:{n}_fpool h:shm:4096000:a0 i:4096000")
        self.r(f"{n}_fpool.create_buffer new:{n}_fb i:0 i:$ev:{n}_t.configure.0 "
               f"i:$ev:{n}_t.configure.1 i:5120 u:1")
        self.attach(n, f"{n}_fb")
        self.rt(c)

    def map_buf(self, c, n, w, h, fill="80", scale=None):
        if scale:
            self.r(f"{n}.set_buffer_scale i:{scale}")
        self.shm_buffer(c, f"{n}_buf", w, h, fill)
        self.attach(n, f"{n}_buf", w, h)
        self.rt(c)
        self.ack(f"{n}_xs")
        self.r(f"{n}.commit")

    def settle(self, wins):
        """wins: [(client, toplevel)]. Ack+commit the re-tile configures so the
        pending layout transaction applies (while pending, a compositor may show saved
        buffers that take no pointer input)."""
        for c, n in wins:
            self.rt(c)
            self.ack(f"{n}_xs")
            self.r(f"{n}.commit")
        for c, n in wins:
            self.rt(c)
        self.wait(10)

    def unmap(self, n):
        self.r(f"{n}.attach o:null i:0 i:0")
        self.r(f"{n}.commit")

    def positioner(self, c, n, w=120, h=80, ax=10, ay=10, aw=20, ah=20,
                   anchor=8, gravity=8, adj=0, off=(0, 0), reactive=False,
                   parent_size=None):
        wm = self.g(c, "wm")
        self.r(f"{wm}.create_positioner new:{n}")
        self.r(f"{n}.set_size i:{w} i:{h}")
        self.r(f"{n}.set_anchor_rect i:{ax} i:{ay} i:{aw} i:{ah}")
        self.r(f"{n}.set_anchor u:{anchor}")
        self.r(f"{n}.set_gravity u:{gravity}")
        self.r(f"{n}.set_constraint_adjustment u:{adj}")
        if off != (0, 0):
            self.r(f"{n}.set_offset i:{off[0]} i:{off[1]}")
        if reactive:
            self.r(f"{n}.set_reactive")
        if parent_size:
            self.r(f"{n}.set_parent_size i:{parent_size[0]} i:{parent_size[1]}")
        return n

    def popup(self, c, n, parent_xs, pos, w=120, h=80, grab_serial=None,
              fill="c0", mapit=True):
        wm = self.g(c, "wm")
        self.surface(c, n)
        self.r(f"{wm}.get_xdg_surface new:{n}_xs o:{n}")
        par = f"o:{parent_xs}" if parent_xs else "o:null"
        self.r(f"{n}_xs.get_popup new:{n}_p {par} o:{pos}")
        if grab_serial:
            self.r(f"{n}_p.grab o:{self.g(c, 'seat')} u:{grab_serial}")
        return n

    def popup_map(self, c, n, w=120, h=80, fill="c0"):
        self.r(f"{n}.commit")
        self.rt(c)
        self.ack(f"{n}_xs")
        self.shm_buffer(c, f"{n}_buf", w, h, fill)
        self.attach(n, f"{n}_buf", w, h)
        self.rt(c)

    def vinput(self, c, ptr=True, kbd=True):
        """Virtual pointer + keyboard on client c (gives the seat caps)."""
        seat = self.g(c, "seat")
        if ptr:
            vpm = self.g(c, "vpm")
            self.r(f"{vpm}.create_virtual_pointer o:{seat} new:{c}_vp")
        if kbd:
            vkm = self.g(c, "vkm")
            self.r(f"{vkm}.create_virtual_keyboard o:{seat} new:{c}_vk")
            self.r(f"{c}_vk.keymap u:1 h:keymap u:{KEYMAP_SIZE}")
        self.rt(c)

    def seat_devs(self, c, ptr=True, kbd=True):
        seat = self.g(c, "seat")
        if ptr:
            self.r(f"{seat}.get_pointer new:{c}_ptr")
        if kbd:
            self.r(f"{seat}.get_keyboard new:{c}_kbd")

    def move_abs(self, vc, x, y, ext=(1280, 800)):
        # absolute warp, then a 1px relative nudge (an absolute warp onto the
        # current cursor position followed by a press can make a compositor drop pointer focus)
        self.r(f"{vc}_vp.motion_absolute u:0 u:{x} u:{y} u:{ext[0]} u:{ext[1]}")
        self.r(f"{vc}_vp.frame")
        self.r(f"{vc}_vp.motion u:0 f:1 f:1")
        self.r(f"{vc}_vp.frame")
        self.rt(vc)  # make the compositor process the input before the target roundtrips

    def move_rel(self, vc, dx, dy):
        self.r(f"{vc}_vp.motion u:0 f:{dx} f:{dy}")
        self.r(f"{vc}_vp.frame")
        self.rt(vc)

    def click(self, vc, btn=BTN_LEFT, press=True, release=True):
        if press:
            self.r(f"{vc}_vp.button u:1 u:{btn} u:1")
            self.r(f"{vc}_vp.frame")
        if release:
            self.r(f"{vc}_vp.button u:2 u:{btn} u:0")
            self.r(f"{vc}_vp.frame")
        self.rt(vc)

    def key(self, vc, code, press=True, release=True):
        if press:
            self.r(f"{vc}_vk.key u:3 u:{code} u:1")
        if release:
            self.r(f"{vc}_vk.key u:4 u:{code} u:0")
        self.rt(vc)

    def text(self):
        hdr = ["# wlfz v1", f"# {self.kind}/{self.name}: {self.desc}"]
        if self.expect:
            hdr.append("# expect: " + " ".join(self.expect))
        if self.persistent:
            hdr.append("# PERSISTENT: " + self.persistent)
        if self.notes:
            for n in self.notes.split("\n"):
                hdr.append("# " + n)
        return "\n".join(hdr + [""] + self.L) + "\n"


def write_all(outdir):
    meta = {}
    for name, p in ALL.items():
        d = os.path.join(outdir, p.kind)
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, name + ".wlfz"), "w") as f:
            f.write(p.text())
        meta[f"{p.kind}/{name}.wlfz"] = {
            "expect": p.expect, "persistent": p.persistent,
            "ifaces": sorted(p.ifaces), "desc": p.desc,
            "allow_errors": p.allow_errors,
            "experr": getattr(p, "experr", None)}
    with open(os.path.join(outdir, "meta.json"), "w") as f:
        json.dump(meta, f, indent=1, sort_keys=True)
    return meta


def lock_surface(p, c, n, lk, out, spb=True):
    p.surface(c, n)
    p.r(f"{lk}.get_lock_surface new:{n}_ls o:{n} o:{out}")
    p.rt(c)
    p.r(f"{n}_ls.ack_configure u:$ev:{n}_ls.configure.0")
    if spb:
        sp = p.g(c, "spb")
        vp = p.g(c, "vpr")
        p.r(f"{sp}.create_u32_rgba_buffer new:{n}_b u:0 u:2147483648 u:0 u:4294967295")
        p.r(f"{vp}.get_viewport new:{n}_vp o:{n}")
        p.r(f"{n}_vp.set_destination i:$ev:{n}_ls.configure.1 i:$ev:{n}_ls.configure.2")
        p.attach(n, f"{n}_b")
    else:
        shm = p.g(c, "shm")
        p.r(f"{shm}.create_pool new:{n}_pool h:shm:4096000:20 i:4096000")
        p.r(f"{n}_pool.create_buffer new:{n}_b i:0 i:$ev:{n}_ls.configure.1 "
            f"i:$ev:{n}_ls.configure.2 i:5120 u:1")
        p.attach(n, f"{n}_b", 1280, 800)
    p.rt(c)

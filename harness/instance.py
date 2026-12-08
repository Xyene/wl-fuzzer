"""One compositor process under test. Python 3, stdlib only.

    inst = SomeTarget.Instance(worker_id=0, ...)   # a subclass, see below
    inst.start(timeout=10)
    inst.env()                      # WAYLAND_DISPLAY, XDG_RUNTIME_DIR, ...
    inst.cov_reset(); inst.cov_read() -> bytes (256 KiB hitcount map)
    inst.settle(timeout=2.0) -> "ok" | "hang" | "dead"
    inst.status() -> None | dict    # see classify.classify()
    inst.stop()

This class owns everything that does not depend on the compositor: a
private XDG_RUNTIME_DIR, the coverage map in POSIX shm (coverage/cov_shim.c,
named by $FUZZ_COV_SHM), sanitizer options, the log, liveness, hang probing
and crash classification. A target subclasses it (targets/<name>/) and
provides:

    argv()             command line (after setup())
    setup(env)         write config files into self.dir, adjust env
    lib_path()         directories prepended to LD_LIBRARY_PATH
    ready(run_dir)     client env once the compositor accepts clients, or
                       None; default: a wayland-N socket answering a sync
    probe(timeout)     does the compositor still answer? default: a
                       wl_display.sync round trip on a new connection
    rules              classify.Rules: what counts as the compositor's code
    env_strip          extra variables removed from the inherited env
"""

import mmap
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import tempfile
import time

from harness import classify

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
COV_LIB_DIR = os.path.join(REPO, "coverage", "build")
UBSAN_SUPP = os.path.join(HERE, "ubsan.supp")
MAP_SIZE = 1024 * 1024
# struct sockaddr_un.sun_path is 108 bytes (107 + NUL); reserve 32 bytes for
# compositor socket names such as "sway-ipc.<uid>.<pid>.sock" and "/".
SUN_PATH_MAX = 107
SOCK_NAME_RESERVE = 32
MAX_RUN_DIR_BYTES = SUN_PATH_MAX - SOCK_NAME_RESERVE


class StartError(RuntimeError):
    pass


class BootCrash(StartError):
    """The compositor crashed (sanitizer, assert, signal) before becoming ready."""

    def __init__(self, msg, status, config="", log_tail=""):
        super().__init__(msg)
        self.status = status
        self.config = config
        self.log_tail = log_tail


def _tgkill(pid, tid, sig):
    """Signal one thread (the main thread has tid == pid); a process-wide
    kill() may land on a worker thread and give a useless stack."""
    try:
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.syscall(234, pid, tid, sig) == 0:  # SYS_tgkill on x86_64
            return
    except (OSError, AttributeError):
        pass
    os.kill(pid, sig)


def asan_options(logp, detect_leaks=False):
    return ":".join([
        "detect_leaks=%d" % (1 if detect_leaks else 0),
        "abort_on_error=1", "halt_on_error=1", "symbolize=1",
        "allocator_may_return_null=1", "malloc_limit_mb=1024",
        "hard_rss_limit_mb=1536",
        # SIGABRT (assert() and our hang probe) also gets a stack trace;
        # sanitizer Abort() unhooks SIGABRT itself, so no recursion.
        "handle_abort=1", "disable_coredump=1",
        # libwayland-client and -server both define the wl_*_interface
        # globals (wayland-protocol.c); a compositor linking both gets a
        # benign ODR report.
        "detect_odr_violation=0",
        "log_path=" + logp,
    ])


def ubsan_options(logp, halt):
    opts = ["print_stacktrace=1", "halt_on_error=%d" % (1 if halt else 0),
            "log_path=" + logp]
    if halt:
        opts.append("abort_on_error=1")
    if os.path.exists(UBSAN_SUPP):
        opts.append("suppressions=" + UBSAN_SUPP)
    return ":".join(opts)


def wl_sync(sock_path, timeout):
    """One wl_display.sync round trip on a new connection: True if the
    compositor answered (callback done or a protocol error) in time."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    deadline = time.monotonic() + timeout
    try:
        s.connect(sock_path)
        # wl_display(1).sync(new_id 2)
        s.sendall(struct.pack("<III", 1, (12 << 16) | 0, 2))
        buf = b""
        while time.monotonic() < deadline:
            chunk = s.recv(4096)
            if not chunk:
                return False
            buf += chunk
            while len(buf) >= 8:
                oid, w = struct.unpack_from("<II", buf)
                size = w >> 16
                if size < 8 or len(buf) < size:
                    break
                if (oid == 2 and (w & 0xffff) == 0) or (oid == 1 and (w & 0xffff) == 0):
                    return True
                buf = buf[size:]
        return False
    except OSError:
        return False
    finally:
        s.close()


class Instance:
    name = "compositor"
    rules = classify.DEFAULT_RULES
    log_name = "compositor.log"
    env_strip = ()

    def __init__(self, worker_id=0, root=None, sanitized=True, coverage=True, base_dir=None,
                 ubsan_halt=True, keep_dir=False, extra_env=None, debug_log=False,
                 detect_leaks=False):
        self.worker_id = worker_id
        self.root = root
        self.sanitized = sanitized
        self.coverage = coverage
        self.ubsan_halt = ubsan_halt
        self.keep_dir = keep_dir
        self.extra_env = dict(extra_env or {})
        self.debug_log = debug_log
        self.detect_leaks = bool(detect_leaks or os.environ.get("WLFZ_LSAN") == "1")
        self.base_dir = base_dir or tempfile.gettempdir()
        self.dir = None
        self.run_dir = None
        self.proc = None
        self._cov_mm = None
        self._cov_path = None
        self._shm_name = None
        self._env = {}
        self._status = None
        self._hang = False
        self._hang_text = ""
        self._hang_info = {}
        self._stopping = False
        self._log_f = None
        self.start_time = None
        self.startup_s = None
        self._ub_offs = {}       # file name -> bytes already scanned (per boot)
        # collect_exit: stop() classifies an ASan report the compositor
        # writes while it exits (teardown use-after-free) into exit_status
        self.collect_exit = False
        self.exit_status = None

    # -- target hooks ------------------------------------------------------
    def argv(self):
        raise NotImplementedError

    def setup(self, env):
        pass

    def lib_path(self):
        return []

    def ready(self, run_dir):
        for n in os.listdir(run_dir):
            if re.fullmatch(r"wayland-\d+", n) and \
                    wl_sync(os.path.join(run_dir, n), 0.5):
                return {"WAYLAND_DISPLAY": n, "XDG_RUNTIME_DIR": run_dir}
        return None

    def probe(self, timeout):
        wd = self._env.get("WAYLAND_DISPLAY")
        return bool(wd) and wl_sync(os.path.join(self.run_dir, wd), timeout)

    # -- lifecycle ---------------------------------------------------------
    def start(self, timeout=10):
        if self.proc is not None:
            raise RuntimeError("already started")
        base = self.base_dir
        self.dir = tempfile.mkdtemp(prefix="wlfz-w%d-" % self.worker_id, dir=base)
        run = os.path.join(self.dir, "run")
        if len(run.encode("utf-8", "surrogateescape")) > MAX_RUN_DIR_BYTES:
            if base != "/tmp" and os.path.isdir("/tmp"):
                shutil.rmtree(self.dir, ignore_errors=True)
                self.dir = tempfile.mkdtemp(prefix="wlfz-w%d-" % self.worker_id, dir="/tmp")
                run = os.path.join(self.dir, "run")
            if len(run.encode("utf-8", "surrogateescape")) > MAX_RUN_DIR_BYTES:
                shutil.rmtree(self.dir, ignore_errors=True)
                self.dir = None
                raise StartError(
                    "XDG_RUNTIME_DIR %r is %d bytes (limit %d for Unix sun_path %d)"
                    % (run, len(run.encode("utf-8", "surrogateescape")),
                       MAX_RUN_DIR_BYTES, SUN_PATH_MAX))
        self._ub_offs = {}
        self.run_dir = run
        os.mkdir(run, 0o700)
        os.chmod(run, 0o700)
        strip = {"WAYLAND_DISPLAY", "DISPLAY", "WAYLAND_SOCKET", "LD_PRELOAD"}
        strip.update(self.env_strip)
        env = {k: v for k, v in os.environ.items() if k not in strip}
        env.update({
            "XDG_RUNTIME_DIR": run,
            "LD_LIBRARY_PATH": ":".join(self.lib_path() + [COV_LIB_DIR]),
            "HOME": self.dir,
        })
        if self.sanitized:
            env["ASAN_OPTIONS"] = asan_options(os.path.join(self.dir, "asan"),
                                               detect_leaks=self.detect_leaks)
            env["UBSAN_OPTIONS"] = ubsan_options(os.path.join(self.dir, "asan"),
                                                 self.ubsan_halt)
        if self.coverage:
            self._shm_name = "wlfz-cov-w%d-%d-%x" % (self.worker_id, os.getpid(),
                                                    int(time.time() * 1e6) & 0xffffff)
            self._cov_path = "/dev/shm/" + self._shm_name
            fd = os.open(self._cov_path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.ftruncate(fd, MAP_SIZE)
                self._cov_mm = mmap.mmap(fd, MAP_SIZE, mmap.MAP_SHARED,
                                         mmap.PROT_READ | mmap.PROT_WRITE)
            finally:
                os.close(fd)
            env["FUZZ_COV_SHM"] = "/" + self._shm_name
        self.setup(env)
        env.update(self.extra_env)
        argv = self.argv()
        exe = argv[0] if os.sep in argv[0] else \
            shutil.which(argv[0], path=env.get("PATH", os.environ.get("PATH")))
        if not exe or not os.path.exists(exe):
            self.stop()
            raise StartError("no %s binary at %s" % (self.name, argv[0]))
        self._log_f = open(os.path.join(self.dir, self.log_name), "wb")
        self.start_time = time.monotonic()
        self.proc = subprocess.Popen(argv, env=env, stdin=subprocess.DEVNULL,
                                     stdout=self._log_f, stderr=subprocess.STDOUT,
                                     start_new_session=True, close_fds=True)
        deadline = self.start_time + timeout
        cenv = None
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                break
            cenv = self.ready(run)
            if cenv:
                break
            time.sleep(0.02)
        if not cenv or self.proc.poll() is not None:
            st = self.status() if self.proc.poll() is not None else None
            tail = self._read_log_tail()
            cfg = ""
            cfg_path = os.path.join(self.dir, "config") if self.dir else ""
            if cfg_path and os.path.exists(cfg_path):
                try:
                    with open(cfg_path, encoding="utf-8", errors="replace") as f:
                        cfg = f.read()
                except OSError:
                    pass
            self.stop()
            msg = "%s failed to start: %s\n%s" % (
                self.name, st["summary"] if st else "timeout", tail[-4000:])
            if st and st.get("kind") in ("asan", "ubsan", "assert", "signal"):
                raise BootCrash(msg, status=st, config=cfg, log_tail=tail)
            raise StartError(msg)
        self.startup_s = time.monotonic() - self.start_time
        self._env = dict(cenv)
        return self

    def env(self):
        return dict(self._env)

    @property
    def pid(self):
        return self.proc.pid if self.proc else None

    def alive(self):
        return self.proc is not None and self.proc.poll() is None

    def stop(self):
        self._stopping = True
        self.exit_status = None
        # only a compositor that was running normally until now; a crash or
        # a hang is status()'s
        was_alive = self.proc is not None and self.proc.poll() is None and \
            not self._hang and self._status is None
        if self.proc is not None and self.proc.poll() is None:
            try:
                os.killpg(self.proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                self.proc.wait(10 if self.detect_leaks else 5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(self.proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                self.proc.wait()
        # kill stragglers in the compositor's session
        if self.proc is not None:
            try:
                os.killpg(self.proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
        if self._log_f:
            self._log_f.close()
            self._log_f = None
        if was_alive and self.collect_exit and self.dir:
            self.exit_status = self._exit_status()
        if self._cov_mm is not None:
            self._cov_mm.close()
            self._cov_mm = None
        if self._cov_path:
            try:
                os.unlink(self._cov_path)
            except FileNotFoundError:
                pass
            self._cov_path = None
        if self.dir and not self.keep_dir:
            shutil.rmtree(self.dir, ignore_errors=True)

    def _exit_status(self):
        """The classified ASan or LeakSanitizer report written while exiting,
        or None. Non-fatal UBSan reports share the asan.* files, so only an
        ASan or LSan error counts."""
        reps = self._read_reports()
        tail = self._read_log_tail(1 << 20)
        both = reps + "\n" + tail
        if "ERROR: AddressSanitizer" not in both and "ERROR: LeakSanitizer" not in both:
            return None
        rc = self.proc.returncode
        st = classify.classify(reps, tail,
                               rc if rc is not None and rc >= 0 else None,
                               -rc if rc is not None and rc < 0 else None,
                               ubsan_fatal=False, rules=self.rules)
        if st.get("kind") == "leak" and not st.get("leak_ours"):
            return None
        st["at_exit"] = True
        return st

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.stop()

    # -- coverage ----------------------------------------------------------
    def cov_reset(self):
        if self._cov_mm is not None:
            self._cov_mm.seek(0)
            self._cov_mm.write(bytes(MAP_SIZE))

    def cov_read(self):
        if self._cov_mm is None:
            return bytes(MAP_SIZE)
        return self._cov_mm[:]

    def cov_restore(self, data):
        """Put back a map read earlier: drops what the harness's own
        requests (state checks) added since."""
        if self._cov_mm is not None:
            self._cov_mm.seek(0)
            self._cov_mm.write(data)

    # -- liveness ----------------------------------------------------------
    def settle(self, timeout=2.0):
        if self.proc is None or self.proc.poll() is not None:
            return "dead"
        if self._hang:
            return "hang"
        if self.probe(timeout):
            return "ok"
        # A crashing compositor may still be writing its ASan report.
        try:
            self.proc.wait(min(3.0, timeout + 1.0))
            return "dead"
        except subprocess.TimeoutExpired:
            pass
        self._hang = True
        return "hang"

    def rss_kb(self):
        try:
            with open("/proc/%d/status" % self.proc.pid) as f:
                for line in f:
                    if line.startswith("VmRSS:"):
                        return int(line.split()[1])
        except (OSError, AttributeError):
            pass
        return None

    # -- crash classification ---------------------------------------------
    def _read_log_tail(self, n=16384):
        if not self.dir:
            return ""
        try:
            with open(os.path.join(self.dir, self.log_name), "rb") as f:
                f.seek(0, os.SEEK_END)
                f.seek(max(0, f.tell() - n))
                return f.read().decode("utf-8", "replace")
        except OSError:
            return ""

    def _read_reports(self):
        out = []
        if not self.dir:
            return ""
        for n in sorted(os.listdir(self.dir)):
            if n.startswith("asan.") or n.startswith("ubsan."):
                try:
                    with open(os.path.join(self.dir, n), "rb") as f:
                        out.append(f.read(4 << 20).decode("utf-8", "replace"))
                except OSError:
                    pass
        return "\n".join(out)

    # hang capture: samples of the stuck process before it is killed
    HANG_SAMPLES = 3          # gdb stack samples
    HANG_GAP = 0.3            # seconds the process runs between samples
    HANG_TIMEOUT = 30.0       # bound on the whole gdb capture
    HANG_STACKS = "hang-stacks.txt"

    def _proc_sample(self, pid):
        """/proc/PID/stat -> (state letter, utime+stime ticks) or (None, None)."""
        try:
            with open("/proc/%d/stat" % pid) as f:
                fields = f.read().rsplit(")", 1)[1].split()
            return fields[0], int(fields[11]) + int(fields[12])
        except (OSError, IndexError, ValueError):
            return None, None

    def hang_capture(self, samples=None, gap=None, timeout=None):
        """Sample the main thread's stack of the live, unresponsive compositor
        with gdb (non-destructive: attach, bt, detach, let it run `gap`
        seconds, re-attach; symbols are loaded once). Returns
        (text, info): text is the raw gdb output, one classify.SAMPLE_MARK
        line before each sample ("" if gdb is missing or failed); info has
        the process state and CPU use measured from /proc, without ptrace."""
        samples = samples or self.HANG_SAMPLES
        gap = self.HANG_GAP if gap is None else gap
        timeout = timeout or self.HANG_TIMEOUT
        pid = self.proc.pid
        info = {}
        st0, t0 = self._proc_sample(pid)
        time.sleep(0.25)
        st1, t1 = self._proc_sample(pid)
        if st1 is not None:
            hz = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100
            info["proc_state"] = st1
            info["cpu"] = round((t1 - t0) / hz / 0.25, 2)
        gdb = shutil.which("gdb")
        if not gdb:
            info["gdb"] = "missing"
            return "", info
        cmd = [gdb, "-q", "-nx", "-batch", "-iex", "set debuginfod enabled off",
               "-ex", "set pagination off", "-ex", "set width 0",
               "-ex", "set print frame-arguments none", "-ex", "set print entry-values no",
               "-p", str(pid)]
        for i in range(samples):
            if i:
                cmd += ["-ex", "detach", "-ex", "shell sleep %g" % gap,
                        "-ex", "attach %d" % pid]
            cmd += ["-ex", "echo %s %d\\n" % (classify.SAMPLE_MARK, i),
                    "-ex", "thread apply all bt 64"]
        t = time.monotonic()
        try:
            p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, start_new_session=True)
        except OSError as e:
            info["gdb"] = "error: %s" % e
            return "", info
        try:
            out, err = p.communicate(timeout=timeout)
            info["gdb"] = "ok" if p.returncode == 0 else "exit %d" % p.returncode
        except subprocess.TimeoutExpired:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            out, err = p.communicate()
            info["gdb"] = "timeout"
        info["gdb_s"] = round(time.monotonic() - t, 2)
        text = out.decode("utf-8", "replace")
        if classify.SAMPLE_MARK not in text:
            info["gdb_error"] = err.decode("utf-8", "replace")[-500:]
            return "", info
        return text, info

    def _hang_probe(self):
        """Kill a hung compositor, capturing where it is stuck: gdb stack
        samples first (hang_capture); if that gave nothing and the build is
        sanitized, SIGABRT the main thread so ASan prints its stack
        (handle_abort=1). Then SIGKILL."""
        self._hang_info = {}
        if self.proc.poll() is not None:
            return
        text, self._hang_info = self.hang_capture()
        self._hang_text = text
        if text:
            with open(os.path.join(self.dir, self.HANG_STACKS), "w") as f:
                f.write(text)
        if not classify.parse_hang_samples(text, self.proc.pid) and self.sanitized \
                and self.proc.poll() is None:
            try:
                _tgkill(self.proc.pid, self.proc.pid, signal.SIGABRT)
                self.proc.wait(8)
            except (ProcessLookupError, subprocess.TimeoutExpired):
                pass
        if self.proc.poll() is None:
            os.killpg(self.proc.pid, signal.SIGKILL)
            self.proc.wait()

    def status(self):
        if self._status is not None:
            return self._status
        if self.proc is None or self._stopping:
            return None
        if self._hang:
            self._hang_probe()
            rc = self.proc.returncode
            text = self._hang_text
            st = classify.classify(self._read_reports(), self._read_log_tail(4 << 20), None,
                                   None, hang=True, ubsan_fatal=self.ubsan_halt,
                                   rules=self.rules,
                                   hang_samples=classify.parse_hang_samples(text, self.proc.pid),
                                   hang_info=self._hang_info)
            st["exit_code"] = rc if rc is not None and rc >= 0 else None
            st["signal"] = -rc if rc is not None and rc < 0 else None
            st["hang_stacks"] = text[-65536:]
            self._status = st
            return st
        rc = self.proc.poll()
        if rc is None:
            return None
        # give the sanitizer log a moment to be flushed by the dying process
        time.sleep(0.05)
        exit_code = rc if rc >= 0 else None
        sig = -rc if rc < 0 else None
        self._status = classify.classify(self._read_reports(), self._read_log_tail(4 << 20),
                                         exit_code, sig, ubsan_fatal=self.ubsan_halt,
                                         rules=self.rules)
        return self._status

    # -- non-fatal UBSan sites -----------------------------------------------
    UB_SCAN_CHUNK = 4 << 20

    def ubsan_scan(self, final=None):
        """Incrementally scan the log (+ any asan.*/ubsan.* files) for UBSan
        reports written since the previous call on this boot. Returns a list
        of site dicts {key, loc, type, summary, stack_sig, report}. Cost is
        O(new bytes), not O(log size). A report still being written is held
        back until the next call (or until the compositor is dead /
        final=True)."""
        if not self.dir or not os.path.isdir(self.dir):
            return []
        if final is None:
            final = not self.alive()
        names = [self.log_name] + sorted(n for n in os.listdir(self.dir)
                                         if n.startswith(("asan.", "ubsan.")))
        sites = []
        for n in names:
            path = os.path.join(self.dir, n)
            off = self._ub_offs.get(n, 0)
            try:
                size = os.path.getsize(path)
            except OSError:
                continue
            while off < size:
                try:
                    with open(path, "rb") as f:
                        f.seek(off)
                        data = f.read(self.UB_SCAN_CHUNK)
                except OSError:
                    break
                if not data:
                    break
                more = off + len(data) < size
                if b"runtime error: " not in data:
                    nl = data.rfind(b"\n")
                    if nl < 0:
                        if not more:
                            break
                        off += len(data)   # >4 MiB line: skip it
                        continue
                    off += nl + 1
                    continue
                # latin-1 maps bytes 1:1, so char offsets == byte offsets
                text = data.decode("latin-1")
                blocks, consumed = classify.ubsan_blocks(text, final=final and not more)
                for s, e, _m in blocks:
                    bt = text[s:e].encode("latin-1").decode("utf-8", "replace")
                    hm = classify._UB_HEAD_RE.match(bt.split("\n", 1)[0])
                    if hm:
                        sites.append(classify.parse_ubsan_site(bt, hm, self.rules))
                adv = consumed
                if adv <= 0:
                    if more and len(data) == self.UB_SCAN_CHUNK:
                        off += len(data)   # pathological: skip
                        continue
                    break
                off += adv
            self._ub_offs[n] = off
        return sites


class CommandInstance(Instance):
    """A compositor given as a command line, with the default readiness
    and liveness checks (Wayland only). Enough to fuzz a compositor that
    needs no target-specific setup:

        CommandInstance(argv=["/path/to/compositor", "--headless"], sanitized=False)
    """

    def __init__(self, argv, name=None, rules=None, **kw):
        super().__init__(**kw)
        self._argv = list(argv)
        self.name = name or os.path.basename(self._argv[0])
        self.rules = rules or classify.Rules(name=self.name)

    def argv(self):
        return list(self._argv)

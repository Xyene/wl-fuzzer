"""Crash classification from sanitizer reports and compositor stderr.

Generic over compositors: what counts as the compositor's own code (for
stack signatures), path prefixes to strip from source locations, and extra
abort patterns come from a Rules object supplied by the target.
"""

import hashlib
import math
import re
import signal


class Rules:
    """Target-specific inputs to classification.

    name           compositor name, used in summaries ("NAME exited ...")
    ours           regex: frame locations in the compositor's own code;
                   None = anything not matching not_ours
    not_ours       regex: library locations never counted as ours
    strip_prefixes source path prefixes removed from UBSan locations
    abort_patterns regexes (multiline) for the compositor's own abort
                   messages, tried after "Assertion ... failed"
    hang_summary   summary of a hang
    idle_funcs     functions of the compositor's main loop that wait for
                   events: a hung stack whose innermost known frame is one
                   of these is "idle" (stopped, or waiting yet unresponsive)
    """

    def __init__(self, name="compositor", ours=None, not_ours=None, strip_prefixes=(),
                 abort_patterns=(), hang_summary="no reply within settle timeout",
                 idle_funcs=("wl_event_loop_dispatch", "wl_display_run")):
        self.name = name
        self.ours = re.compile(ours) if isinstance(ours, str) else ours
        self.not_ours = re.compile(not_ours) if isinstance(not_ours, str) else \
            (not_ours or NOT_OURS_RE)
        self.strip_prefixes = tuple(strip_prefixes)
        self.abort_patterns = tuple(abort_patterns)
        self.hang_summary = hang_summary
        self.idle_funcs = frozenset(idle_funcs)


_FRAME_RE = re.compile(r"^\s*#(\d+)\s+0x[0-9a-fA-F]+\s+(?:in\s+(\S+)\s*)?(.*)$")
_SAN_FUNC_RE = re.compile(
    r"^(__interceptor_|__interceptor_trampoline_|__asan|__ubsan|__sanitizer|"
    r"__lsan|___interceptor|_interceptor|__libc_|__GI_|_start$|raise$|abort$|"
    r"__pthread_kill|pthread_kill|__restore_rt|__cxa_|"
    r"malloc$|calloc$|realloc$|strdup$|strndup$)")
NOT_OURS_RE = re.compile(r"(subprojects/(wayland|pixman|libdrm|libxkbcommon)/|"
                         r"libwayland|libpixman|libdrm|libxkbcommon|libc\.so|"
                         r"libasan|libubsan|ld-linux)")
_SUFFIX_RE = re.compile(r"\.(isra|constprop|part|cold|lto_priv|localalias)(\.\d+)*")


def parse_frames(text):
    """First contiguous stack in `text` -> list of (func, location)."""
    frames, started = [], False
    for line in text.splitlines():
        m = _FRAME_RE.match(line)
        if m:
            started = True
            frames.append((m.group(2) or "??", m.group(3).strip()))
        elif started:
            break
    return frames


def _clean_func(f):
    f = _SUFFIX_RE.sub("", f)
    return f.split("(")[0]


def _is_ours(func, loc, rules):
    f = _clean_func(func)
    if _SAN_FUNC_RE.match(f) or "libasan" in loc or "libubsan" in loc:
        return False
    mine = rules.ours.search(loc) if rules.ours else (loc and f != "??")
    return bool(mine) and not rules.not_ours.search(loc)


def stack_signature(frames, rules=None):
    rules = rules or DEFAULT_RULES
    ours, other = [], []
    for func, loc in frames:
        f = _clean_func(func)
        if _SAN_FUNC_RE.match(f) or "libasan" in loc or "libubsan" in loc:
            continue
        if _is_ours(func, loc, rules):
            ours.append(f)
        elif f != "??":
            other.append(f)
    sig = ours[:3] or other[:3]
    return "|".join(sig)


_LSAN_BLOCK_RE = re.compile(
    r"^Direct leak of (\d+) byte\(s\) in (\d+) object\(s\) allocated from:\n((?:[ \t]+#.*\n)+)",
    re.M)
_LSAN_STARTUP_FUNCS = frozenset({
    "init_signals", "server_init", "load_main_config", "root_create",
    "root_create_scratch", "wlr_backend_start",
})


def lsan_direct_leaks(text, rules=None):
    """Parse Direct leak blocks from a LeakSanitizer report, keeping only
    leaks with at least one compositor/wlroots frame and excluding single-object
    startup allocations. Returns [(objs, bytes, sig), ...] sorted descending."""
    rules = rules or DEFAULT_RULES
    found = []
    for m in _LSAN_BLOCK_RE.finditer(text):
        nbytes, nobjs = int(m.group(1)), int(m.group(2))
        frames = parse_frames(m.group(3))
        ours = [_clean_func(f) for f, loc in frames if _is_ours(f, loc, rules)]
        if not ours:
            continue
        if nobjs == 1 and (_LSAN_STARTUP_FUNCS & set(ours)):
            continue
        found.append((nobjs, nbytes, "|".join(ours[:3])))
    found.sort(key=lambda x: (x[0], x[1]), reverse=True)
    return found


def _first_match(text, pats):
    for p in pats:
        m = re.search(p, text, re.M)
        if m:
            return m
    return None


# ---------------------------------------------------------------- hang stacks
#
# A hung compositor is sampled several times with gdb before it is killed
# (instance.Instance._hang_probe). Each sample is one "thread apply all bt"
# preceded by a SAMPLE_MARK line. gdb prints inlined frames without an
# address ("#5  func (...) at file:line"), which _FRAME_RE does not accept,
# so gdb output has its own parser.

SAMPLE_MARK = "@@wlfz-hang-sample"
_GDB_THREAD_RE = re.compile(r"^Thread \d+ \(.*?\bLWP (\d+)\)")
_GDB_FRAME_RE = re.compile(r"^#(\d+)\s+(?:0x[0-9a-fA-F]+\s+in\s+)?(\S+)\s+\((.*)$")
_GDB_LOC_RE = re.compile(r"\)\s+(?:at|from)\s+(\S+)\s*$")
# share of samples a frame must be in to be part of a hang's hot path
HANG_QUORUM = 0.6


def parse_gdb_threads(text):
    """One gdb 'thread apply all bt' dump -> {lwp: [(func, location), ...]}
    (innermost frame first). Threads without an LWP get key None."""
    threads, cur = {}, None
    for line in text.splitlines():
        m = _GDB_THREAD_RE.match(line)
        if m:
            cur = threads.setdefault(int(m.group(1)), [])
            continue
        if line.startswith("#") and cur is None:
            cur = threads.setdefault(None, [])
        m = _GDB_FRAME_RE.match(line)
        if m and cur is not None:
            lm = _GDB_LOC_RE.search(line)
            cur.append((m.group(2), lm.group(1) if lm else ""))
    return threads


def parse_hang_samples(text, pid=None):
    """Text written by the hang probe -> list of main-thread stacks, one per
    sample. The main thread is the one whose LWP equals pid (else the
    lowest LWP)."""
    if not text:
        return []
    parts = text.split(SAMPLE_MARK)
    out = []
    for part in parts[1:] if len(parts) > 1 else parts:
        th = parse_gdb_threads(part)
        if len(th) > 1:
            th.pop(None, None)
        if not th:
            continue
        key = pid if pid in th else min(th, key=lambda k: k or 0)
        if th[key]:
            out.append(th[key])
    return out


def _known(func):
    f = _clean_func(func)
    return bool(f) and not f.startswith("?") and not _SAN_FUNC_RE.match(f)


def hang_hot_path(samples, quorum=HANG_QUORUM):
    """Frames (innermost first) shared by at least `quorum` of the samples,
    aligned from the outermost frame inwards.

    A loop spends its time in different callees from sample to sample; the
    frames from main() down to the looping function are the same in every
    sample. Walking from the outermost frame inwards and following the
    branch most samples take, as long as it holds a quorum, gives that
    path: the loop and its callers, plus a callee only if the loop spends
    most of its time in it. Frames are compared by function name (line
    numbers move inside a loop body)."""
    stacks = []
    for fr in samples:
        fr = list(fr)
        while fr and not _known(fr[-1][0]):    # _start, __libc_start_main, ??
            fr.pop()
        if fr:
            stacks.append(fr[::-1])
    if not stacks:
        return []
    need = max(1, math.ceil(quorum * len(stacks) - 1e-9))
    active, path, d = stacks, [], 0
    while True:
        groups = {}
        for st in active:
            if d < len(st):
                groups.setdefault(_clean_func(st[d][0]), []).append(st)
        if not groups:
            break
        best = max(groups.values(), key=len)
        if len(best) < need:
            break
        path.append(best[0][d])
        active, d = best, d + 1
    return path[::-1]


def hang_signature(samples, rules=None, quorum=HANG_QUORUM):
    """Main-thread stack samples of a hung compositor -> (stack_sig, info).
    stack_sig is the crash rule (stack_signature) applied to the hot path;
    "" if there is no usable stack. info: "samples"; "frames", the hot path
    innermost first as "func location"; "shallow", True when no frame of
    the compositor's own code lies inside the innermost main-loop frame
    (Rules.idle_funcs): the samples share no point where it is stuck, only
    the event loop (idle, stopped, or busy with different events)."""
    rules = rules or DEFAULT_RULES
    path = hang_hot_path(samples, quorum)
    info = {"samples": len(samples), "frames": ["%s %s" % f for f in path[:40]],
            "shallow": False}
    if not path:
        return "", info
    loop = next((i for i, (f, _l) in enumerate(path) if _clean_func(f) in rules.idle_funcs),
                None)
    if loop is not None:
        info["shallow"] = not any(_is_ours(f, l, rules) for f, l in path[:loop])
    return stack_signature(path, rules), info


def hang_type(info):
    """Classify a hang from hang_signature's info plus the probe's /proc
    readings ("proc_state", "cpu" = CPU seconds per second):
      stopped  the process is stopped (SIGSTOP, a tracer)
      idle     waiting in the event loop, not answering, no CPU use
      busy     using CPU, but the samples share only the event loop:
               slow (an event flood), not stuck; the stack is no signature
      loop     using CPU inside the same code in every sample
      blocked  not using CPU, stuck in the same code (deadlock, blocking call)
      unknown  no stack"""
    if info.get("proc_state") in ("T", "t"):
        return "stopped"
    if not info.get("samples"):
        return "unknown"
    busy = (info.get("cpu") or 0) >= 0.5
    if info.get("shallow"):
        return "busy" if busy else "idle"
    if info.get("cpu") is None:
        return "unknown"
    return "loop" if busy else "blocked"


# ---------------------------------------------------------------- UBSan reports
#
# Measured with GCC 14 libubsan: UBSan reports go to the compositor's
# stderr (its log), NOT to the ASan log_path file, in both halting and
# non-halting mode. A report is one "<loc>: runtime error: <msg>" line
# followed by contiguous "#N 0x..." frame lines and a blank line. libubsan
# reports each source location at most once per process.

_UB_HEAD_RE = re.compile(r"^(?P<loc>.*?): runtime error: (?P<msg>.*)$")
# checks GCC never recovers from, even with halt_on_error=0
_UB_UNRECOVERABLE_RE = re.compile(
    r"execution reached an unreachable program point|"
    r"execution reached the end of a value-returning function")


def _norm_loc(loc, rules):
    loc = loc.strip()
    while loc.startswith("../"):
        loc = loc[3:]
    for pre in rules.strip_prefixes:
        if loc.startswith(pre):
            loc = loc[len(pre):]
    return loc


def ubsan_msg_type(msg):
    """'signed integer overflow: 1 + 2 ...' -> 'signed integer overflow';
    messages without a ':' get numbers/addresses normalized."""
    m = re.match(r"^([^:;']+?):\s", msg)
    if m:
        return m.group(1).strip()
    t = re.sub(r"0x[0-9a-fA-F]+", "ADDR", msg)
    t = re.sub(r"-?\d+", "N", t)
    return t.strip()[:160]


def ubsan_site_key(loc, mtype):
    return hashlib.sha1(("%s|%s" % (loc, mtype)).encode()).hexdigest()[:12]


def ubsan_blocks(text, final=True):
    """Find UBSan reports in text. Returns (blocks, consumed_chars) where each
    block is (start, end, head_match). A trailing report not yet terminated by
    a non-frame line is held back (excluded, consumed stops before it) unless
    final=True."""
    blocks = []
    # the last split element is "" (text ends with "\n") or a partial line;
    # either way only the complete lines before it are considered.
    complete = text.split("\n")[:-1]
    offs = []
    o = 0
    for ln in complete:
        offs.append(o)
        o += len(ln) + 1
    consumed = o
    i = 0
    n = len(complete)
    while i < n:
        m = _UB_HEAD_RE.match(complete[i])
        if not m:
            i += 1
            continue
        j = i + 1
        while j < n and _FRAME_RE.match(complete[j]):
            j += 1
        if j >= n and not final:
            consumed = offs[i]          # unterminated: re-read next time
            break
        end = offs[j] if j < n else o
        blocks.append((offs[i], end, m))
        i = j
    return blocks, consumed


def parse_ubsan_site(block_text, m, rules=None):
    rules = rules or DEFAULT_RULES
    loc = _norm_loc(m.group("loc"), rules)
    msg = m.group("msg").strip()
    mtype = ubsan_msg_type(msg)
    return {"key": ubsan_site_key(loc, mtype), "loc": loc, "type": mtype,
            "summary": ("UBSan: " + msg)[:500],
            "stack_sig": stack_signature(parse_frames(block_text), rules),
            "report": block_text[:8192]}


def _strip_nonfatal_ubsan(text):
    """Remove recoverable UBSan reports from text (non-halting mode). An
    unrecoverable one (unreachable / missing return) is kept: it is fatal."""
    blocks, _ = ubsan_blocks(text, final=True)
    if not blocks:
        return text
    out, last = [], 0
    for s, e, m in blocks:
        if _UB_UNRECOVERABLE_RE.search(m.group("msg")):
            continue
        out.append(text[last:s])
        last = e
    out.append(text[last:])
    return "".join(out)


def classify(report, log_tail, exit_code, sig, hang=False, ubsan_fatal=True, rules=None,
             hang_samples=None, hang_info=None):
    """Build the status() dict from sanitizer report text + compositor stderr.

    hang=True: the stack_sig comes only from the hang capture: hang_samples
    (main-thread stacks, see hang_signature) or else the ASan report of the
    probe's SIGABRT. Without either, or for a "busy" hang (hang_type), it
    is "hang:<summary>", never a stack from an unrelated earlier report in
    the log. hang_info (the probe's /proc readings) is merged into the
    status's "hang" dict together with hang_signature's info and the type.

    ubsan_fatal=False (UBSan halt_on_error=0): recoverable UBSan reports did
    not kill the compositor, so they are ignored for kind/summary/stack_sig; the fatal
    error (ASan report, assert/ABRT, signal, exit) is classified instead."""
    rules = rules or DEFAULT_RULES
    orig_report, orig_tail = report, log_tail
    if not ubsan_fatal:
        report = _strip_nonfatal_ubsan(report)
        log_tail = _strip_nonfatal_ubsan(log_tail)
    text = report + "\n" + log_tail
    kind, summary, stack_from = None, "", report or log_tail
    m_asan = re.search(r"^.*ERROR: AddressSanitizer: (.*)$", text, re.M)
    m_lsan = re.search(r"^.*ERROR: LeakSanitizer: (.*)$", text, re.M)
    m_ubsan = re.search(r"^(.*runtime error: .*)$", text, re.M)
    m_assert = _first_match(text, [r"^(.*Assertion .* failed.*)$"] + list(rules.abort_patterns))
    m_abrt = m_asan if (m_asan and "ABRT" in m_asan.group(1)) else None
    if m_abrt:
        # a later non-ABRT ASan error (unlikely) still wins
        m_asan = re.search(r"^.*ERROR: AddressSanitizer: (?!ABRT)(.*)$", text, re.M)
    m_rss = re.search(r"^==\d+==AddressSanitizer: ((hard rss limit exhausted|"
                      r"out of memory|allocator is out of memory)[^\n]*)$", text, re.M)
    hinfo = None
    lsan_ours = []
    if hang:
        kind = "hang"
        summary = rules.hang_summary
        stack_from = ""
        hinfo = dict(hang_info or {})
        if hang_samples:
            hsig, hi = hang_signature(hang_samples, rules)
            hi["source"] = "gdb"
        elif m_abrt:
            hsig, hi = hang_signature([parse_frames(text[m_abrt.start():])], rules)
            hi["source"] = "sigabrt"
        else:
            hsig, hi = "", {"source": None, "samples": 0}
        hinfo.update(hi)
        hinfo["type"] = hang_type(hinfo)
        if hinfo["type"] == "busy":
            hsig = ""
    elif m_asan:
        kind = "asan"
        ms = re.search(r"^SUMMARY: AddressSanitizer: (\S+)", text, re.M)
        what = ms.group(1) if ms else m_asan.group(1).split(" ")[0]
        acc = re.search(r"^((READ|WRITE) of size \d+)", text[m_asan.start():], re.M)
        summary = "AddressSanitizer: " + what + (" (%s)" % acc.group(1) if acc else "")
        if what == "SEGV":
            summary += " " + " ".join(m_asan.group(1).split(" ")[1:5])
        stack_from = text[m_asan.start():]
    elif m_rss:
        kind = "asan"
        summary = "AddressSanitizer: " + m_rss.group(1).strip()
        stack_from = ""  # reported from ASan's background thread: no useful stack
    elif m_lsan:
        kind = "leak"
        ms = re.search(r"^SUMMARY: AddressSanitizer: (\d+ byte\(s\) leaked in \d+ allocation\(s\)\.?)",
                       text, re.M)
        lsan_ours = lsan_direct_leaks(text[m_lsan.start():], rules)
        if lsan_ours:
            nobjs, nbytes, _lsig = lsan_ours[0]
            summary = "LeakSanitizer: %d byte(s) in %d object(s) (%s)" % (
                nbytes, nobjs, ms.group(1) if ms else m_lsan.group(1).strip())
        else:
            summary = "LeakSanitizer: " + (ms.group(1) if ms else m_lsan.group(1).strip())
        m_dir = re.search(r"^(Direct|Indirect) leak of .*$", text[m_lsan.start():], re.M)
        stack_from = text[m_lsan.start() + m_dir.start():] if m_dir else text[m_lsan.start():]
    elif m_ubsan:
        kind = "ubsan"
        summary = re.sub(r"^.*?runtime error: ", "UBSan: ", m_ubsan.group(1).strip())
        stack_from = text[m_ubsan.start():]
    elif m_abrt:
        # handle_abort=1: abort() without a sanitizer error = assert/abort.
        kind = "assert"
        summary = m_assert.group(1).strip() if m_assert else "abort()"
        stack_from = text[m_abrt.start():]
    elif sig == signal.SIGABRT or m_assert:
        kind = "assert"
        summary = m_assert.group(1).strip() if m_assert else "SIGABRT"
    elif sig is not None:
        kind = "signal"
        try:
            summary = "killed by " + signal.Signals(sig).name
        except ValueError:
            summary = "killed by signal %d" % sig
    else:
        kind = "exit"
        summary = "%s exited with code %s" % (rules.name, exit_code)
    if hinfo is not None:
        sig_str = hsig
    elif kind == "leak" and lsan_ours:
        sig_str = lsan_ours[0][2]
    else:
        sig_str = stack_signature(parse_frames(stack_from), rules)
    if not sig_str:
        short = re.sub(r"\s*\(.*$", "", summary.split(" on ")[0])
        short = re.sub(r"^(AddressSanitizer|UBSan): ", "", short)
        sig_str = "%s:%s" % (kind, short[:60])
    out = {"kind": kind, "exit_code": exit_code, "signal": sig,
           "summary": summary[:500], "stack_sig": sig_str,
           "report": orig_report[-65536:], "log_tail": orig_tail[-8192:]}
    if kind == "asan" and "use-after-free" in summary:
        uaf_text = text[m_asan.start():] if m_asan else text
        m_freed = re.search(r"^freed by thread T\d+ here:", uaf_text, re.M)
        m_alloc = re.search(r"^previously allocated by thread T\d+ here:", uaf_text, re.M)
        freed_sig = stack_signature(parse_frames(uaf_text[m_freed.end():]), rules) if m_freed else ""
        alloc_sig = stack_signature(parse_frames(uaf_text[m_alloc.end():]), rules) if m_alloc else ""
        if freed_sig or alloc_sig:
            out["freed_sig"] = freed_sig
            out["alloc_sig"] = alloc_sig
            out["uaf_key"] = "%s||%s" % (sig_str, freed_sig or alloc_sig)
    if kind == "leak":
        out["leak_ours"] = bool(lsan_ours)
    if hinfo is not None:
        out["hang"] = hinfo
    return out


def hang_stack_sig(status):
    """The stack_sig of a hang status if it came from a stack, else None
    (no capture, or the "hang:<summary>" fallback)."""
    if not status or status.get("kind") != "hang":
        return None
    s = status.get("stack_sig") or ""
    return s if s and not s.startswith("hang:") else None


DEFAULT_RULES = Rules()

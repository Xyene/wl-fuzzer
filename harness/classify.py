"""Crash classification from sanitizer reports and compositor stderr.

Generic over compositors: what counts as the compositor's own code (for
stack signatures), path prefixes to strip from source locations, and extra
abort patterns come from a Rules object supplied by the target.
"""

import hashlib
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
    """

    def __init__(self, name="compositor", ours=None, not_ours=None, strip_prefixes=(),
                 abort_patterns=(), hang_summary="no reply within settle timeout"):
        self.name = name
        self.ours = re.compile(ours) if isinstance(ours, str) else ours
        self.not_ours = re.compile(not_ours) if isinstance(not_ours, str) else \
            (not_ours or NOT_OURS_RE)
        self.strip_prefixes = tuple(strip_prefixes)
        self.abort_patterns = tuple(abort_patterns)
        self.hang_summary = hang_summary


_FRAME_RE = re.compile(r"^\s*#(\d+)\s+0x[0-9a-fA-F]+\s+(?:in\s+(\S+)\s*)?(.*)$")
_SAN_FUNC_RE = re.compile(
    r"^(__interceptor_|__interceptor_trampoline_|__asan|__ubsan|__sanitizer|"
    r"__lsan|___interceptor|_interceptor|__libc_|__GI_|_start$|raise$|abort$|"
    r"__pthread_kill|pthread_kill|__restore_rt|__cxa_)")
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


def stack_signature(frames, rules=None):
    rules = rules or DEFAULT_RULES
    ours, other = [], []
    for func, loc in frames:
        f = _clean_func(func)
        if _SAN_FUNC_RE.match(f) or "libasan" in loc or "libubsan" in loc:
            continue
        mine = rules.ours.search(loc) if rules.ours else (loc and f != "??")
        if mine and not rules.not_ours.search(loc):
            ours.append(f)
        elif f != "??":
            other.append(f)
    sig = ours[:3] or other[:3]
    return "|".join(sig)


def _first_match(text, pats):
    for p in pats:
        m = re.search(p, text, re.M)
        if m:
            return m
    return None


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


def classify(report, log_tail, exit_code, sig, hang=False, ubsan_fatal=True, rules=None):
    """Build the status() dict from sanitizer report text + compositor stderr.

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
    m_ubsan = re.search(r"^(.*runtime error: .*)$", text, re.M)
    m_assert = _first_match(text, [r"^(.*Assertion .* failed.*)$"] + list(rules.abort_patterns))
    m_abrt = m_asan if (m_asan and "ABRT" in m_asan.group(1)) else None
    if m_abrt:
        # a later non-ABRT ASan error (unlikely) still wins
        m_asan = re.search(r"^.*ERROR: AddressSanitizer: (?!ABRT)(.*)$", text, re.M)
    m_rss = re.search(r"^==\d+==AddressSanitizer: ((hard rss limit exhausted|"
                      r"out of memory|allocator is out of memory)[^\n]*)$", text, re.M)
    if hang:
        kind = "hang"
        summary = rules.hang_summary
        if m_abrt:
            stack_from = text[m_abrt.start():]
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
    frames = parse_frames(stack_from)
    sig_str = stack_signature(frames, rules)
    if not sig_str:
        short = re.sub(r"\s*\(.*$", "", summary.split(" on ")[0])
        short = re.sub(r"^(AddressSanitizer|UBSan): ", "", short)
        sig_str = "%s:%s" % (kind, short[:60])
    return {"kind": kind, "exit_code": exit_code, "signal": sig,
            "summary": summary[:500], "stack_sig": sig_str,
            "report": orig_report[-65536:], "log_tail": orig_tail[-8192:]}


DEFAULT_RULES = Rules()

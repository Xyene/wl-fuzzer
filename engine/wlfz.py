"""Round-trip-safe AST for .wlfz programs.

Every input line becomes one Line node.  A Line keeps its original text
(`raw`) until it is modified, so serialize(parse(x)) == x byte-for-byte.
Ops are additionally decoded into (kind, fields) so mutators can work on
them; comments, blanks and unparseable lines are opaque.
"""
from __future__ import annotations

import re

NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
OP_KINDS = ("connect", "disconnect", "bind", "bind!", "req", "rawreq", "raw",
            "roundtrip", "dispatch", "ctl", "wait", "x11", "name", "sendsize",
            "drain", "xfercheck", "syncobj_signal",
            "fd_shm", "fd_trunc", "fd_grow", "fd_write", "fd_close")
# old op names still accepted: "ipc" was "ctl" in programs from earlier
# campaigns. Parsed as the new kind; the line's text is kept as written.
OP_ALIASES = {"ipc": "ctl"}


class ParseError(ValueError):
    pass


def tokenize(s: str) -> list[str]:
    """Split on whitespace, but keep "..." (with C escapes) inside one token."""
    toks: list[str] = []
    i, n = 0, len(s)
    while i < n:
        c = s[i]
        if c in " \t":
            i += 1
            continue
        if c == "#":
            break
        j = i
        buf = []
        while j < n and s[j] not in " \t":
            if s[j] == '"':
                buf.append('"')
                j += 1
                while j < n and s[j] != '"':
                    if s[j] == "\\" and j + 1 < n:
                        buf.append(s[j:j + 2])
                        j += 2
                    else:
                        buf.append(s[j])
                        j += 1
                if j >= n:
                    raise ParseError("unterminated string")
                buf.append('"')
                j += 1
            else:
                buf.append(s[j])
                j += 1
        toks.append("".join(buf))
        i = j
    return toks


def c_escape(text: str) -> str:
    out = []
    for ch in text:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\t":
            out.append("\\t")
        elif o < 0x20 or o == 0x7f:
            out.append("\\x%02x" % o)
        else:
            out.append(ch)
    return "".join(out)


def c_unescape(body: str) -> str:
    out = []
    i = 0
    while i < len(body):
        ch = body[i]
        if ch == "\\" and i + 1 < len(body):
            nx = body[i + 1]
            if nx == "n":
                out.append("\n"); i += 2; continue
            if nx == "t":
                out.append("\t"); i += 2; continue
            if nx == "x" and i + 3 < len(body) + 0 and re.match(r"[0-9a-fA-F]{2}", body[i + 2:i + 4]):
                out.append(chr(int(body[i + 2:i + 4], 16))); i += 4; continue
            out.append(nx); i += 2; continue
        out.append(ch)
        i += 1
    return "".join(out)


def quote(text: str) -> str:
    return '"' + c_escape(text) + '"'


def unquote(tok: str) -> str:
    if len(tok) >= 2 and tok[0] == '"' and tok[-1] == '"':
        return c_unescape(tok[1:-1])
    raise ParseError("not a quoted string: %r" % tok)


class Line:
    """One line of a program. kind is None for comment/blank/opaque lines."""

    __slots__ = ("kind", "fields", "raw", "comment")

    def __init__(self, kind=None, fields=None, raw=None, comment=""):
        self.kind = kind
        self.fields = list(fields or [])
        self.raw = raw          # original text; None once modified
        self.comment = comment  # trailing "# ..." (kept when re-rendered)

    # ---- construction helpers
    @classmethod
    def op(cls, kind, *fields):
        return cls(kind, [str(f) for f in fields])

    @classmethod
    def comment_line(cls, text):
        return cls(None, [], raw="# " + text)

    def copy(self):
        return Line(self.kind, list(self.fields), self.raw, self.comment)

    def touch(self):
        self.raw = None

    def set_field(self, i, val):
        self.fields[i] = str(val)
        self.raw = None

    @property
    def is_op(self):
        return self.kind is not None

    def render(self) -> str:
        if self.raw is not None:
            return self.raw
        s = " ".join([self.kind] + self.fields)
        if self.comment:
            s += "  " + self.comment
        return s

    def __repr__(self):
        return "Line(%r)" % self.render()


def parse_line(text: str, strict: bool = False) -> Line:
    stripped = text.strip()
    if not stripped or stripped.startswith("#"):
        return Line(None, [], raw=text)
    try:
        toks = tokenize(stripped)
    except ParseError:
        if strict:
            raise
        return Line(None, [], raw=text)
    comment = ""
    # tokenize stops at an unquoted '#': keep the trailing comment
    m = _trailing_comment(stripped)
    if m is not None:
        comment = m
    kind = OP_ALIASES.get(toks[0], toks[0]) if toks else None
    if kind not in OP_KINDS:
        if strict:
            raise ParseError("unknown op: %r" % stripped)
        return Line(None, [], raw=text)
    return Line(kind, toks[1:], raw=text, comment=comment)


def _trailing_comment(s: str):
    inq = False
    i = 0
    while i < len(s):
        c = s[i]
        if inq:
            if c == "\\":
                i += 2
                continue
            if c == '"':
                inq = False
        elif c == '"':
            inq = True
        elif c == "#":
            return s[i:]
        i += 1
    return None


class Program:
    __slots__ = ("lines", "trailing_newline")

    def __init__(self, lines=None, trailing_newline=True):
        self.lines: list[Line] = list(lines or [])
        self.trailing_newline = trailing_newline

    @classmethod
    def parse(cls, text: str, strict: bool = False) -> "Program":
        if text == "":
            return cls([], trailing_newline=False)
        tn = text.endswith("\n")
        body = text[:-1] if tn else text
        return cls([parse_line(t, strict) for t in body.split("\n")], tn)

    def serialize(self) -> str:
        s = "\n".join(l.render() for l in self.lines)
        if self.trailing_newline and self.lines:
            s += "\n"
        return s

    __str__ = serialize

    def copy(self) -> "Program":
        return Program([l.copy() for l in self.lines], self.trailing_newline)

    def ops(self):
        """[(line_index, Line)] for op lines only."""
        return [(i, l) for i, l in enumerate(self.lines) if l.is_op]

    def op_count(self):
        return sum(1 for l in self.lines if l.is_op)

    def ensure_header(self):
        if not self.lines or self.lines[0].render().strip() != "# wlfz v1":
            self.lines.insert(0, Line(None, [], raw="# wlfz v1"))
        return self


# ---- argument token helpers ------------------------------------------------

def arg_kind(tok: str) -> str:
    """Return the prefix of an argument token ('i','u','f','s','a','o','new','h')."""
    return tok.split(":", 1)[0]


def names_defined(line: Line) -> list[str]:
    """Program names created by this op (bind NAME / new:NAME...)."""
    out = []
    if line.kind in ("bind", "bind!") and len(line.fields) >= 2:
        out.append(line.fields[1])
    elif line.kind == "name" and line.fields and NAME_RE.match(line.fields[0]):
        out.append(line.fields[0])
    elif line.kind == "fd_shm" and line.fields and NAME_RE.match(line.fields[0]):
        out.append(line.fields[0])
    elif line.kind == "connect" and line.fields:
        # the client's display and registry (implicit names)
        out += [line.fields[0] + "_display", line.fields[0] + "_registry"]
    elif line.kind in ("req", "rawreq"):
        for t in line.fields[1:]:
            if t.startswith("new:"):
                parts = t.split(":")
                if len(parts) >= 2 and NAME_RE.match(parts[1]):
                    out.append(parts[1])
    return out


def names_used(line: Line) -> list[str]:
    """Program names referenced (not defined) by this op."""
    out = []
    if line.kind == "req" and line.fields:
        out.append(line.fields[0].split(".", 1)[0])
    elif line.kind == "rawreq" and line.fields:
        if "#" not in line.fields[0]:          # not a raw id (cN#ID)
            out.append(line.fields[0])
    if line.kind in ("req", "rawreq"):
        for t in line.fields[1:]:
            if t.startswith("o:") and not t.startswith("o:#") and not t.startswith("o:$") and t != "o:null":
                out.append(t[2:])
            elif t.startswith(("u:$ev:", "i:$ev:", "f:$ev:", "s:$ev:")):
                ref = t.split(":", 2)[2]
                out.append(ref.split(".", 1)[0])
            elif t.startswith("h:$") and NAME_RE.match(t[3:]):
                out.append(t[3:])
    elif line.kind == "name" and len(line.fields) >= 2 and line.fields[1].startswith("o:$ev:"):
        out.append(line.fields[1][6:].split(".", 1)[0])
    elif line.kind == "syncobj_signal" and line.fields and NAME_RE.match(line.fields[0]):
        out.append(line.fields[0])
    elif line.kind in ("fd_trunc", "fd_grow", "fd_write", "fd_close") and line.fields and NAME_RE.match(line.fields[0]):
        out.append(line.fields[0])
    return out


def rename_line(line: Line, mapping: dict[str, str]) -> Line:
    """Return a copy with program names renamed per mapping."""
    if not line.is_op or not mapping:
        return line.copy()
    nl = line.copy()
    f = nl.fields
    changed = False

    def rn(name):
        nonlocal changed
        if name in mapping:
            changed = True
            return mapping[name]
        return name

    if nl.kind in ("bind", "bind!") and len(f) >= 2:
        f[1] = rn(f[1])
    elif nl.kind == "req" and f:
        obj, _, rq = f[0].partition(".")
        f[0] = rn(obj) + "." + rq
    elif nl.kind == "rawreq" and f and "#" not in f[0]:
        f[0] = rn(f[0])
    elif nl.kind == "name" and len(f) >= 2 and f[1].startswith("o:$ev:"):
        obj, _, rest = f[1][6:].partition(".")
        f[0] = rn(f[0])
        f[1] = "o:$ev:" + rn(obj) + "." + rest
    elif nl.kind == "syncobj_signal" and f and NAME_RE.match(f[0]):
        f[0] = rn(f[0])
    elif nl.kind in ("fd_shm", "fd_trunc", "fd_grow", "fd_write", "fd_close") and f and NAME_RE.match(f[0]):
        f[0] = rn(f[0])
    if nl.kind in ("req", "rawreq"):
        for i in range(1, len(f)):
            t = f[i]
            if t.startswith("new:"):
                parts = t.split(":")
                if len(parts) >= 2:
                    parts[1] = rn(parts[1])
                    f[i] = ":".join(parts)
            elif t.startswith("o:") and not t.startswith(("o:#", "o:$")) and t != "o:null":
                f[i] = "o:" + rn(t[2:])
            elif t.startswith("h:$") and NAME_RE.match(t[3:]):
                f[i] = "h:$" + rn(t[3:])
            elif re.match(r"[uifs]:\$ev:", t):
                pre, ref = t[:5], t[5:]
                obj, _, rest = ref.partition(".")
                f[i] = pre + rn(obj) + "." + rest
    if changed:
        nl.raw = None
    return nl


def rename_clients(line: Line, cmap: dict[str, str]) -> Line:
    nl = line.copy()
    if nl.kind in ("connect", "disconnect", "bind", "bind!", "raw", "roundtrip", "dispatch",
                   "sendsize") and nl.fields:
        if nl.fields[0] in cmap:
            nl.fields[0] = cmap[nl.fields[0]]
            nl.raw = None
    return nl

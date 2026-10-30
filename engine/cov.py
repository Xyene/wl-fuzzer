"""AFL-style coverage bucketing + a global virgin map.

The hitcount map is 256 KiB of bytes.  Each byte is folded into one of 8
"bucket bits" (1,2,3,4-7,8-15,16-31,32-127,128+), exactly like AFL's
count_class_lookup8.  A case's bucketed map is a bytes object where each
position holds the single bucket-bit for that edge.  The virgin map starts
all-1 bits; new coverage = bucket bits present in the case but still virgin.

Comparison is done on the whole 256 KiB with int-level &/| so the hot path
avoids a Python per-byte loop.
"""
from __future__ import annotations

MAP_SIZE = 1048576

# AFL count_class_lookup8: raw count -> single bucket bit
_CLASS = bytearray(256)
for _i in range(256):
    if _i == 0:
        _CLASS[_i] = 0
    elif _i == 1:
        _CLASS[_i] = 1
    elif _i == 2:
        _CLASS[_i] = 2
    elif _i == 3:
        _CLASS[_i] = 4
    elif _i <= 7:
        _CLASS[_i] = 8
    elif _i <= 15:
        _CLASS[_i] = 16
    elif _i <= 31:
        _CLASS[_i] = 32
    elif _i <= 127:
        _CLASS[_i] = 64
    else:
        _CLASS[_i] = 128
_CLASS = bytes(_CLASS)

ZERO = b"\x00" * MAP_SIZE


def classify(raw: bytes) -> bytes:
    """Fold a raw hitcount map into per-edge bucket bits."""
    if len(raw) != MAP_SIZE:
        raw = (raw + ZERO)[:MAP_SIZE]
    return raw.translate(_CLASS)


class Virgin:
    """Global virgin map: a byte is the set of bucket-bits NOT yet seen."""

    def __init__(self):
        self.v = bytearray(b"\xff" * MAP_SIZE)
        self._vint = int.from_bytes(self.v, "little")

    def novelty(self, bucketed: bytes) -> bytes | None:
        """Return the new bucket bits (bucketed & virgin), or None if nothing new.

        Does NOT mutate the virgin map (call commit() to do that)."""
        bint = int.from_bytes(bucketed, "little")
        new = bint & self._vint
        if new == 0:
            return None
        return new.to_bytes(MAP_SIZE, "little")

    def commit(self, bucketed: bytes) -> int:
        """Clear seen bits from virgin; return count of bytes that gained bits."""
        bint = int.from_bytes(bucketed, "little")
        new = bint & self._vint
        if new == 0:
            return 0
        self._vint &= ~bint
        self.v = bytearray(self._vint.to_bytes(MAP_SIZE, "little"))
        return _popcount_bytes(new.to_bytes(MAP_SIZE, "little"))

    def edges_seen(self) -> int:
        """Number of edge positions with at least one bucket bit retired."""
        # virgin byte != 0xff means some bit was retired there
        return MAP_SIZE - self.v.count(0xff)

    def snapshot(self) -> bytes:
        return bytes(self.v)

    def load(self, data: bytes):
        self.v = bytearray(data)
        self._vint = int.from_bytes(self.v, "little")


def _popcount_bytes(b: bytes) -> int:
    return int.from_bytes(b, "little").bit_count()


def intersect(a: bytes, b: bytes) -> bytes:
    """Bitwise AND of two bucketed maps."""
    return (int.from_bytes(a, "little") & int.from_bytes(b, "little")).to_bytes(MAP_SIZE, "little")


def is_empty(b: bytes) -> bool:
    return not any(b)

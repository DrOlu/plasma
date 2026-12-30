"""Bounded cardinality sketches for storm volumes.

A bot army can present hundreds of thousands of distinct sources or paths in
a few minutes. Exact per-source tables grow with the attack; a HyperLogLog
sketch is a fixed 256-byte register file (p=8) that estimates distinct counts
with a few percent error and merges across windows or hosts without a lake.

The sketch stores registers, never values. It is used by the edge streaming
state where the number of distinct sources is unbounded, and is a small,
self-contained primitive for any other cardinality question.
"""

from __future__ import annotations

import base64
import hashlib
import math
from collections.abc import Iterable

DEFAULT_P = 8
MAX_P = 14


class HLL:
    """HyperLogLog distinct-count sketch (fixed size, mergeable)."""

    def __init__(self, p: int = DEFAULT_P, registers: bytes | None = None):
        self.p = max(4, min(int(p), MAX_P))
        self.m = 1 << self.p
        if registers is not None:
            data = bytes(registers)
            if len(data) != self.m:
                raise ValueError(f"register file must be {self.m} bytes")
            self.registers = bytearray(data)
        else:
            self.registers = bytearray(self.m)

    @staticmethod
    def _hash64(value) -> int:
        digest = hashlib.blake2b(str(value).encode("utf-8", "replace"),
                                 digest_size=8).digest()
        return int.from_bytes(digest, "big")

    def add(self, value) -> None:
        if value is None:
            return
        hashed = self._hash64(value)
        index = hashed >> (64 - self.p)
        remaining = hashed & ((1 << (64 - self.p)) - 1)
        rank = 1
        # leading zeros in the remaining bits + 1
        if remaining == 0:
            rank = (64 - self.p) + 1
        else:
            rank = (64 - self.p) - remaining.bit_length() + 1
        rank = min(rank, 255)
        self.registers[index] = max(self.registers[index], rank)

    def update(self, values: Iterable) -> None:
        for value in values:
            self.add(value)

    def merge(self, other: HLL) -> HLL:
        """Union with another sketch of the same precision (max registers)."""
        if isinstance(other, HLL) and other.p == self.p:
            for index, value in enumerate(other.registers):
                self.registers[index] = max(self.registers[index], value)
        return self

    def estimate(self) -> int:
        m = self.m
        alpha = 0.673 if m == 16 else (0.697 if m == 32 else
                                       (0.709 if m == 64 else 0.7213 / (1 + 1.079 / m)))
        zeros = 0
        harmonic = 0.0
        for register in self.registers:
            if register == 0:
                zeros += 1
                harmonic += 1.0
            else:
                harmonic += 2.0 ** (-register)
        raw = alpha * m * m / harmonic
        if raw <= 2.5 * m and zeros:
            return round(m * math.log(m / zeros))
        return round(raw)

    def to_dict(self) -> dict:
        return {"p": self.p,
                "registers": base64.b64encode(bytes(self.registers)).decode("ascii")}

    @classmethod
    def from_dict(cls, data) -> HLL:
        if not isinstance(data, dict):
            return cls()
        p = int(data.get("p") or DEFAULT_P)
        try:
            raw = base64.b64decode(str(data.get("registers") or ""))
        except (ValueError, TypeError):
            raw = b""
        if len(raw) != (1 << max(4, min(p, MAX_P))):
            return cls(p)
        return cls(p, raw)

    @classmethod
    def from_values(cls, values: Iterable, p: int = DEFAULT_P) -> HLL:
        sketch = cls(p)
        sketch.update(values)
        return sketch


def distinct(values: Iterable, p: int = DEFAULT_P) -> int:
    return HLL.from_values(values, p=p).estimate()
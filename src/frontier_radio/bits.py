"""Pack and unpack bits. The most significant bit of each byte comes first."""

from __future__ import annotations

import numpy as np

_WEIGHTS = (1 << np.arange(7, -1, -1)).astype(np.uint8)


def unpack_bits(data: bytes) -> np.ndarray:
    """Expand bytes to a one-dimensional array of ``0`` and ``1``."""
    if not data:
        return np.zeros(0, dtype=np.uint8)
    raw = np.frombuffer(data, dtype=np.uint8)
    return ((raw[:, np.newaxis] >> np.arange(7, -1, -1)) & np.uint8(1)).astype(np.uint8).reshape(-1)


def pack_bits(bits: np.ndarray) -> bytes:
    """Pack ``0``/``1`` bits into bytes. The length must be a multiple of eight."""
    flat = np.ascontiguousarray(bits, dtype=np.uint8).reshape(-1)
    if flat.size % 8 != 0:
        raise ValueError("bit length is not a multiple of 8")
    if flat.size and np.any((flat != 0) & (flat != 1)):
        raise ValueError("bits must be 0 or 1")
    packed = flat.reshape(-1, 8) @ _WEIGHTS
    return packed.astype(np.uint8).tobytes()

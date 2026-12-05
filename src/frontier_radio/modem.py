"""Binary phase-shift keying with unit symbol energy.

Bit ``0`` maps to ``+1`` and bit ``1`` maps to ``-1``. The demodulator returns
``log P(bit = 0) / P(bit = 1)``, which for this mapping is ``4 * Re(y) / N0``.
``noise_var`` is the complex noise variance ``N0``.
"""

from __future__ import annotations

import numpy as np


def modulate(bits: np.ndarray) -> np.ndarray:
    data = np.ascontiguousarray(bits, dtype=np.uint8).reshape(-1)
    if data.size == 0 or np.any((data != 0) & (data != 1)):
        raise ValueError("bits must be a non-empty array of 0 and 1")
    return (1.0 - 2.0 * data.astype(np.float64)).astype(np.complex128)


def demodulate(symbols: np.ndarray, noise_var: float) -> np.ndarray:
    if noise_var <= 0.0:
        raise ValueError("noise variance must be positive")
    received = np.ascontiguousarray(symbols, dtype=np.complex128).reshape(-1)
    return (4.0 * np.real(received) / float(noise_var)).astype(np.float64)

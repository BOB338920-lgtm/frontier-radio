"""Complex additive white Gaussian noise with a caller-supplied generator.

``esn0_db`` is the ratio of symbol energy to the complex noise variance ``N0``, in
decibels. Symbol energy is ``1``, so ``N0 = 10 ** (-esn0_db / 10)``. Each of the real
and imaginary parts has variance ``N0 / 2``.
"""

from __future__ import annotations

import numpy as np


def awgn(
    symbols: np.ndarray, esn0_db: float, rng: np.random.Generator
) -> tuple[np.ndarray, float]:
    transmitted = np.ascontiguousarray(symbols, dtype=np.complex128)
    noise_var = float(10.0 ** (-esn0_db / 10.0))
    scale = np.sqrt(noise_var / 2.0)
    real = rng.standard_normal(transmitted.shape)
    imag = rng.standard_normal(transmitted.shape)
    noise = scale * (real + 1j * imag)
    return transmitted + noise, noise_var

"""Convolutional encoder, Viterbi decoder, and the repetition baseline."""

from __future__ import annotations

import numpy as np

from frontier_radio.coding import (
    GENERATOR_0,
    GENERATOR_1,
    MEMORY,
    decode,
    encode,
    repetition_decode,
    repetition_encode,
)


def _reference_encode(bits: np.ndarray) -> np.ndarray:
    """Independent encoder using the documented shift-register convention."""
    coded: list[int] = []
    state = 0
    for bit in [*bits.tolist(), *([0] * MEMORY)]:
        register = (bit << MEMORY) | state
        coded.append((register & GENERATOR_0).bit_count() & 1)
        coded.append((register & GENERATOR_1).bit_count() & 1)
        state = (bit << (MEMORY - 1)) | (state >> 1)
    return np.array(coded, dtype=np.uint8)


def test_generators_and_first_branch() -> None:
    assert GENERATOR_0 == 0o171
    assert GENERATOR_1 == 0o133
    coded = encode(np.array([1], dtype=np.uint8))
    # From state 0, input 1 sets only the newest tap, which both generators use.
    assert coded[0] == 1
    assert coded[1] == 1


def test_encoder_matches_reference_and_round_trips() -> None:
    rng = np.random.default_rng(7)
    bits = rng.integers(0, 2, size=96, dtype=np.uint8)
    coded = encode(bits)
    assert np.array_equal(coded, _reference_encode(bits))
    perfect = np.where(coded == 0, 12.0, -12.0)
    assert np.array_equal(decode(perfect), bits)


def test_viterbi_corrects_four_channel_bit_errors() -> None:
    rng = np.random.default_rng(11)
    bits = rng.integers(0, 2, size=128, dtype=np.uint8)
    coded = encode(bits)
    ratios = np.where(coded == 0, 8.0, -8.0).astype(np.float64)
    for index in (20, 21, 40, 80):
        ratios[index] = -ratios[index]
    assert np.array_equal(decode(ratios), bits)


def test_repetition_soft_combine() -> None:
    bits = np.array([0, 1, 1, 0], dtype=np.uint8)
    coded = repetition_encode(bits)
    ratios = np.where(coded == 0, 1.0, -1.0).astype(np.float64)
    ratios[0] = -0.2  # a weak contradiction of the first copy of bit 0
    assert np.array_equal(repetition_decode(ratios), bits)

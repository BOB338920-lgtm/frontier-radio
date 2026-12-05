"""CCSDS/NASA rate-1/2, constraint-length-7 convolutional code and soft Viterbi.

Generators are the standard octal polynomials ``171`` and ``133``. The most significant
bit of each generator taps the current input bit. Code bits are emitted in generator
order. The encoder appends six zero tail bits, so a block of ``k`` information bits
becomes ``2 * (k + 6)`` code bits and the trellis ends in the zero state.

Soft metrics use the log-likelihood ratio ``log P(bit = 0) / P(bit = 1)``. A positive
ratio favors bit ``0``.
"""

from __future__ import annotations

import numpy as np

MEMORY = 6
CONSTRAINT_LENGTH = MEMORY + 1
# 171 octal = 0b1111001, 133 octal = 0b1011011.
GENERATOR_0 = 0o171
GENERATOR_1 = 0o133
_STATES = 1 << MEMORY
_UNREACHABLE = -1.0e300

_NEXT = np.empty((_STATES, 2), dtype=np.int16)
_OUTPUT = np.empty((_STATES, 2, 2), dtype=np.int8)


def _parity(value: int) -> int:
    return value.bit_count() & 1


for _state in range(_STATES):
    for _bit in (0, 1):
        _register = (_bit << MEMORY) | _state
        _OUTPUT[_state, _bit, 0] = _parity(_register & GENERATOR_0)
        _OUTPUT[_state, _bit, 1] = _parity(_register & GENERATOR_1)
        _NEXT[_state, _bit] = (_bit << (MEMORY - 1)) | (_state >> 1)


def encode(bits: np.ndarray) -> np.ndarray:
    """Encode information bits and append the zero tail."""
    data = np.ascontiguousarray(bits, dtype=np.uint8).reshape(-1)
    if data.size == 0:
        raise ValueError("information block is empty")
    if np.any((data != 0) & (data != 1)):
        raise ValueError("bits must be 0 or 1")
    stream = np.concatenate([data, np.zeros(MEMORY, dtype=np.uint8)])
    coded = np.empty(stream.size * 2, dtype=np.uint8)
    state = 0
    for index, bit in enumerate(stream.tolist()):
        coded[2 * index] = _OUTPUT[state, bit, 0]
        coded[2 * index + 1] = _OUTPUT[state, bit, 1]
        state = int(_NEXT[state, bit])
    if state != 0:
        raise RuntimeError("zero tail did not return the encoder to state 0")
    return coded


def decode(llr: np.ndarray) -> np.ndarray:
    """Soft-decision Viterbi decode. Returns the information bits, without the tail."""
    values = np.ascontiguousarray(llr, dtype=np.float64).reshape(-1)
    if values.size % 2 != 0:
        raise ValueError("LLR length must be even")
    steps = values.size // 2
    if steps <= MEMORY:
        raise ValueError("frame is shorter than the zero tail")

    metric = np.full(_STATES, _UNREACHABLE)
    metric[0] = 0.0
    back_state = np.empty((steps, _STATES), dtype=np.int16)
    back_bit = np.empty((steps, _STATES), dtype=np.uint8)

    for time in range(steps):
        first = float(values[2 * time])
        second = float(values[2 * time + 1])
        updated = np.full(_STATES, _UNREACHABLE)
        # The tail bits are known zeros, so only the zero branch is legal there.
        branch_limit = 1 if time >= steps - MEMORY else 2
        for state in range(_STATES):
            base = float(metric[state])
            if base <= _UNREACHABLE / 2:
                continue
            for bit in range(branch_limit):
                nxt = int(_NEXT[state, bit])
                score = base
                score += (1 - 2 * int(_OUTPUT[state, bit, 0])) * first
                score += (1 - 2 * int(_OUTPUT[state, bit, 1])) * second
                if score > updated[nxt]:
                    updated[nxt] = score
                    back_state[time, nxt] = state
                    back_bit[time, nxt] = bit
        metric = updated

    if float(metric[0]) <= _UNREACHABLE / 2:
        raise ValueError("decoder found no path to the zero state")

    recovered = np.empty(steps, dtype=np.uint8)
    state = 0
    for time in range(steps - 1, -1, -1):
        recovered[time] = back_bit[time, state]
        state = int(back_state[time, state])
    return recovered[:-MEMORY].copy()


def repetition_encode(bits: np.ndarray) -> np.ndarray:
    """Repeat each bit twice. This is the matched-length baseline, not a strong code."""
    data = np.ascontiguousarray(bits, dtype=np.uint8).reshape(-1)
    if data.size == 0 or np.any((data != 0) & (data != 1)):
        raise ValueError("bits must be a non-empty array of 0 and 1")
    return np.repeat(data, 2)


def repetition_decode(llr: np.ndarray) -> np.ndarray:
    """Combine each repeated pair by adding the two log-likelihood ratios."""
    values = np.ascontiguousarray(llr, dtype=np.float64).reshape(-1)
    if values.size == 0 or values.size % 2 != 0:
        raise ValueError("LLR length must be a positive even number")
    combined = values.reshape(-1, 2).sum(axis=1)
    return (combined < 0.0).astype(np.uint8)

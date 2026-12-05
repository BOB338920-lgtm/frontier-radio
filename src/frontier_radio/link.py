"""Carry one authenticated record across a simulated additive-white-Gaussian-noise channel."""

from __future__ import annotations

from collections.abc import Callable

import numpy as np

from frontier_radio.bits import pack_bits, unpack_bits
from frontier_radio.channel import awgn
from frontier_radio.coding import decode, encode, repetition_decode, repetition_encode
from frontier_radio.crypto import AuthenticationError, Session
from frontier_radio.modem import demodulate, modulate


def deliver(
    sender: Session,
    receiver: Session,
    plaintext: bytes,
    esn0_db: float,
    rng: np.random.Generator,
) -> bytes:
    """Seal, encode, modulate, add noise, decode, and open one plaintext.

    A decoded frame that is not the authentic record raises
    :class:`frontier_radio.crypto.AuthenticationError`. The channel uses the supplied
    generator; key generation does not.
    """
    record = sender.seal(plaintext)
    information = unpack_bits(record)
    coded = encode(information)
    symbols = modulate(coded)
    received, noise_var = awgn(symbols, esn0_db, rng)
    ratios = demodulate(received, noise_var)
    recovered_bits = decode(ratios)
    if recovered_bits.size != information.size:
        raise AuthenticationError("record rejected")
    return receiver.open(pack_bits(recovered_bits))


def block_errors(
    esn0_db: float,
    *,
    blocks: int,
    block_bits: int,
    seed: int,
) -> tuple[int, int]:
    """Count block errors for the convolutional code and for repetition of length two.

    Both schemes spend two channel uses on each information bit. The convolutional
    encoder also sends a six-bit zero tail. The comparison uses one seeded generator
    and identical information bits for the two codes.
    """
    if blocks < 1 or block_bits < 1:
        raise ValueError("blocks and block_bits must be positive")
    rng = np.random.default_rng(seed)
    coded_errors = 0
    repetition_errors = 0
    for _ in range(blocks):
        bits = rng.integers(0, 2, size=block_bits, dtype=np.uint8)
        coded_errors += _failed(bits, encode(bits), esn0_db, rng, decode)
        repetition_errors += _failed(
            bits, repetition_encode(bits), esn0_db, rng, repetition_decode
        )
    return coded_errors, repetition_errors


def _failed(
    bits: np.ndarray,
    coded: np.ndarray,
    esn0_db: float,
    rng: np.random.Generator,
    decoder: Callable[[np.ndarray], np.ndarray],
) -> int:
    received, noise_var = awgn(modulate(coded), esn0_db, rng)
    recovered = decoder(demodulate(received, noise_var))
    if recovered.shape != bits.shape or not np.array_equal(recovered, bits):
        return 1
    return 0

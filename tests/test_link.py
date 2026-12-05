"""End-to-end coded channel and the seeded block-error comparison."""

from __future__ import annotations

import numpy as np
import pytest

from frontier_radio.crypto import AuthenticationError, connect
from frontier_radio.link import block_errors, deliver


def test_message_survives_moderate_noise() -> None:
    initiator, responder = connect()
    plaintext = b"Frontier Radio: this simulated transmission is authenticated and coded."
    recovered = deliver(initiator, responder, plaintext, 4.0, np.random.default_rng(0))
    assert recovered == plaintext


def test_deep_fade_is_rejected_instead_of_delivered() -> None:
    initiator, responder = connect()
    with pytest.raises(AuthenticationError):
        deliver(initiator, responder, b"must not arrive corrupted", -12.0, np.random.default_rng(1))


def test_convolutional_code_beats_repetition_at_two_decibels() -> None:
    coded, repeated = block_errors(2.0, blocks=12, block_bits=160, seed=0)
    assert coded < repeated

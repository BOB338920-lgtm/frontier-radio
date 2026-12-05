"""Handshake, record authentication, replay, and reflection."""

from __future__ import annotations

import pytest

from frontier_radio.crypto import (
    SUITE,
    AuthenticationError,
    HandshakeError,
    Identity,
    Initiator,
    Responder,
    connect,
)


def _pair() -> tuple[Initiator, Responder]:
    initiator_id = Identity.generate()
    responder_id = Identity.generate()
    return (
        Initiator(initiator_id, responder_id.public_bytes),
        Responder(responder_id, initiator_id.public_bytes),
    )


def test_handshake_and_both_directions() -> None:
    initiator, responder = connect()
    assert initiator.suite == SUITE
    left = b"initiator to responder"
    right = b"responder to initiator"
    assert responder.open(initiator.seal(left)) == left
    assert initiator.open(responder.seal(right)) == right
    assert responder.open(initiator.seal(b"")) == b""


def test_tamper_replay_and_reflection_fail() -> None:
    initiator, responder = connect()
    record = initiator.seal(b"payload")
    tampered = bytearray(record)
    tampered[-1] ^= 0x01
    with pytest.raises(AuthenticationError, match="rejected"):
        responder.open(bytes(tampered))
    # A rejected copy does not consume the counter, so the genuine record still opens.
    assert responder.open(record) == b"payload"
    with pytest.raises(AuthenticationError, match="out of order"):
        responder.open(record)

    reflected = initiator.seal(b"do not reflect")
    with pytest.raises(AuthenticationError):
        initiator.open(reflected)


def test_wrong_peer_and_altered_handshake_fail() -> None:
    initiator_id = Identity.generate()
    responder_id = Identity.generate()
    initiator = Initiator(initiator_id, responder_id.public_bytes)
    responder = Responder(responder_id, initiator_id.public_bytes)
    stranger = Identity.generate()
    message_one = initiator.start()
    message_two = responder.respond(message_one)

    impostor = Responder(stranger, initiator_id.public_bytes)
    forged = impostor.respond(message_one)
    with pytest.raises(HandshakeError):
        initiator.finish(forged)

    altered = bytearray(message_two)
    altered[-1] ^= 0x01
    with pytest.raises(HandshakeError):
        initiator.finish(bytes(altered))


def test_truncated_message_is_rejected() -> None:
    initiator, _responder = _pair()
    with pytest.raises(HandshakeError):
        initiator.finish(b"FR1")

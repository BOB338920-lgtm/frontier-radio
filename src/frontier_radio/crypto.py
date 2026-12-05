"""Hybrid session encryption for Frontier Radio.

The handshake composes four standardized primitives from the ``cryptography`` library:

* X25519 (RFC 7748) for an ephemeral elliptic-curve exchange
* ML-KEM-768 (FIPS 203) for an ephemeral post-quantum encapsulation
* ML-DSA-65 (FIPS 204) long-term signatures over the handshake transcript
* HKDF-SHA-384 (RFC 5869) to derive two AES-256-GCM record keys

Records use AES-256-GCM (NIST SP 800-38D) with a monotonic counter. A reused,
reordered, or altered record fails closed.

This is a documented demonstration protocol. It is not TLS, and it is not a
FIPS-validated module. The primitives themselves are the standard ones.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = b"FR1"
VERSION = 1
NONCE_LEN = 32
X25519_LEN = 32
SHARED_LEN = 32
KEM_PUBLIC_LEN = 1184
KEM_CIPHERTEXT_LEN = 1088
SIGNATURE_PUBLIC_LEN = 1952
SIGNATURE_LEN = 3309
RECORD_COUNTER_LEN = 8
GCM_TAG_LEN = 16
GCM_NONCE_LEN = 12
MAX_PLAINTEXT = 4096
MAX_COUNTER = 2**64

_INFO = b"frontier-radio/v1/keys"
_RECORD_AAD = b"frontier-radio/v1/record"
_CONTEXT_INITIATOR = b"frontier-radio/v1/sig/initiator"
_CONTEXT_RESPONDER = b"frontier-radio/v1/sig/responder"
_TRANSCRIPT_LABEL = b"frontier-radio/v1/transcript"
SUITE = "X25519 + ML-KEM-768, ML-DSA-65, HKDF-SHA-384, AES-256-GCM"

_M1_LEN = len(MAGIC) + 1 + NONCE_LEN + X25519_LEN + KEM_PUBLIC_LEN
_M2_LEN = len(MAGIC) + 1 + NONCE_LEN + X25519_LEN + KEM_CIPHERTEXT_LEN + SIGNATURE_LEN
_M3_LEN = len(MAGIC) + 1 + SIGNATURE_LEN


class RadioError(Exception):
    """Base class for Frontier Radio protocol failures."""


class HandshakeError(RadioError):
    """The handshake was truncated, altered, or signed by an unexpected key."""


class AuthenticationError(RadioError):
    """A record failed authentication, or its counter was not the next expected value."""


def _sha384(data: bytes) -> bytes:
    digest = hashes.Hash(hashes.SHA384())
    digest.update(data)
    return digest.finalize()


def _require_len(name: str, value: bytes, expected: int) -> bytes:
    if len(value) != expected:
        raise HandshakeError(f"{name} has the wrong length")
    return value


def _transcript(
    initiator_public: bytes,
    responder_public: bytes,
    nonce_a: bytes,
    x25519_a: bytes,
    kem_public: bytes,
    nonce_b: bytes,
    x25519_b: bytes,
    kem_ciphertext: bytes,
) -> bytes:
    return b"".join(
        (
            _TRANSCRIPT_LABEL,
            bytes((VERSION,)),
            initiator_public,
            responder_public,
            nonce_a,
            x25519_a,
            kem_public,
            nonce_b,
            x25519_b,
            kem_ciphertext,
        )
    )


def _derive(shared_x: bytes, shared_kem: bytes, transcript: bytes) -> tuple[bytes, bytes]:
    if len(shared_x) != SHARED_LEN or len(shared_kem) != SHARED_LEN:
        raise HandshakeError("shared secret has the wrong length")
    if shared_x == bytes(SHARED_LEN):
        raise HandshakeError("X25519 shared secret was rejected")
    material = HKDF(
        algorithm=hashes.SHA384(),
        length=64,
        salt=_sha384(transcript),
        info=_INFO,
    ).derive(shared_x + shared_kem)
    return material[:32], material[32:]


def _sign(key: mldsa.MLDSA65PrivateKey, message: bytes, context: bytes) -> bytes:
    signature = key.sign(message, context=context)
    if len(signature) != SIGNATURE_LEN:
        raise HandshakeError("signature has the wrong length")
    return signature


def _verify(public: bytes, signature: bytes, message: bytes, context: bytes) -> None:
    if len(signature) != SIGNATURE_LEN:
        raise HandshakeError("signature has the wrong length")
    try:
        mldsa.MLDSA65PublicKey.from_public_bytes(public).verify(
            signature, message, context=context
        )
    except (InvalidSignature, ValueError) as exc:
        raise HandshakeError("signature verification failed") from exc


@dataclass
class _HandshakeSecrets:
    send_key: bytes
    receive_key: bytes


class Identity:
    """A long-term ML-DSA-65 signing identity. Share only :attr:`public_bytes`."""

    def __init__(self, signing_key: mldsa.MLDSA65PrivateKey) -> None:
        self._signing_key = signing_key
        public = signing_key.public_key().public_bytes_raw()
        self.public_bytes = _require_len("ML-DSA public key", public, SIGNATURE_PUBLIC_LEN)

    @staticmethod
    def generate() -> Identity:
        return Identity(mldsa.MLDSA65PrivateKey.generate())

    def _sign(self, message: bytes, context: bytes) -> bytes:
        return _sign(self._signing_key, message, context)


class Session:
    """AES-256-GCM record keys for one party after a finished handshake.

    ``send_direction`` is ``0`` for the initiator and ``1`` for the responder. The
    direction is bound into the nonce and the associated data, so a record cannot be
    reflected back to its sender.
    """

    def __init__(self, send_key: bytes, receive_key: bytes, send_direction: int) -> None:
        if send_direction not in (0, 1):
            raise ValueError("send direction must be 0 or 1")
        self._send_key = send_key
        self._receive_key = receive_key
        self._send_direction = send_direction
        self._receive_direction = 1 - send_direction
        self._send_counter = 0
        self._receive_counter = 0
        self.suite = SUITE

    def seal(self, plaintext: bytes) -> bytes:
        if not isinstance(plaintext, bytes):
            raise TypeError("plaintext must be bytes")
        if len(plaintext) > MAX_PLAINTEXT:
            raise ValueError(f"plaintext is longer than {MAX_PLAINTEXT} bytes")
        if self._send_counter >= MAX_COUNTER:
            raise RadioError("send counter is exhausted")
        counter = self._send_counter
        record = _seal(self._send_key, counter, self._send_direction, plaintext)
        self._send_counter = counter + 1
        return record

    def open(self, record: bytes) -> bytes:
        if self._receive_counter >= MAX_COUNTER:
            raise RadioError("receive counter is exhausted")
        plaintext = _open(self._receive_key, self._receive_counter, self._receive_direction, record)
        self._receive_counter += 1
        return plaintext


def _direction_nonce(counter: int, direction: int) -> bytes:
    # 4-byte direction prefix + 8-byte counter = 12-byte GCM nonce.
    return direction.to_bytes(4, "big") + counter.to_bytes(RECORD_COUNTER_LEN, "big")


def _seal(key: bytes, counter: int, direction: int, plaintext: bytes) -> bytes:
    nonce = _direction_nonce(counter, direction)
    header = counter.to_bytes(RECORD_COUNTER_LEN, "big")
    associated = _RECORD_AAD + bytes((direction,)) + header
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, associated)
    return header + ciphertext


def _open(key: bytes, expected: int, direction: int, record: bytes) -> bytes:
    minimum = RECORD_COUNTER_LEN + GCM_TAG_LEN
    if len(record) < minimum or len(record) > minimum + MAX_PLAINTEXT:
        raise AuthenticationError("record rejected")
    counter = int.from_bytes(record[:RECORD_COUNTER_LEN], "big")
    if counter != expected:
        raise AuthenticationError("record out of order")
    nonce = _direction_nonce(counter, direction)
    associated = _RECORD_AAD + bytes((direction,)) + record[:RECORD_COUNTER_LEN]
    try:
        return AESGCM(key).decrypt(nonce, record[RECORD_COUNTER_LEN:], associated)
    except InvalidTag as exc:
        raise AuthenticationError("record rejected") from exc


class Initiator:
    """Opens a session toward a responder whose ML-DSA public key is already known."""

    def __init__(self, identity: Identity, peer_public: bytes) -> None:
        self._identity = identity
        self._peer_public = _require_len(
            "peer ML-DSA public key", peer_public, SIGNATURE_PUBLIC_LEN
        )
        self._started = False
        self._finished = False
        self._nonce_a = b""
        self._x25519: X25519PrivateKey | None = None
        self._x25519_public = b""
        self._kem: mlkem.MLKEM768PrivateKey | None = None
        self._kem_public = b""

    def start(self) -> bytes:
        if self._started:
            raise HandshakeError("handshake already started")
        self._started = True
        self._nonce_a = os.urandom(NONCE_LEN)
        self._x25519 = X25519PrivateKey.generate()
        self._x25519_public = self._x25519.public_key().public_bytes_raw()
        self._kem = mlkem.MLKEM768PrivateKey.generate()
        self._kem_public = self._kem.public_key().public_bytes_raw()
        _require_len("X25519 public key", self._x25519_public, X25519_LEN)
        _require_len("ML-KEM public key", self._kem_public, KEM_PUBLIC_LEN)
        return b"".join(
            (MAGIC, bytes((1,)), self._nonce_a, self._x25519_public, self._kem_public)
        )

    def finish(self, message_two: bytes) -> tuple[bytes, Session]:
        if not self._started or self._finished:
            raise HandshakeError("handshake is not ready to finish")
        if self._x25519 is None or self._kem is None:
            raise HandshakeError("handshake is not ready to finish")
        parsed = _parse_m2(message_two)
        try:
            peer_x = X25519PublicKey.from_public_bytes(parsed["x25519"])
            shared_x = self._x25519.exchange(peer_x)
            shared_kem = self._kem.decapsulate(parsed["ciphertext"])
        except (TypeError, ValueError) as exc:
            raise HandshakeError("key agreement failed") from exc
        transcript = _transcript(
            self._identity.public_bytes,
            self._peer_public,
            self._nonce_a,
            self._x25519_public,
            self._kem_public,
            parsed["nonce"],
            parsed["x25519"],
            parsed["ciphertext"],
        )
        _verify(self._peer_public, parsed["signature"], transcript, _CONTEXT_RESPONDER)
        message = transcript + parsed["signature"]
        signature = self._identity._sign(message, _CONTEXT_INITIATOR)
        send_key, receive_key = _derive(shared_x, shared_kem, transcript)
        self._finished = True
        self._x25519 = None
        self._kem = None
        return MAGIC + bytes((3,)) + signature, Session(send_key, receive_key, 0)


class Responder:
    """Accepts a session from an initiator whose ML-DSA public key is already known."""

    def __init__(self, identity: Identity, peer_public: bytes) -> None:
        self._identity = identity
        self._peer_public = _require_len(
            "peer ML-DSA public key", peer_public, SIGNATURE_PUBLIC_LEN
        )
        self._responded = False
        self._confirmed = False
        self._transcript = b""
        self._signature = b""
        self._keys: _HandshakeSecrets | None = None

    def respond(self, message_one: bytes) -> bytes:
        if self._responded:
            raise HandshakeError("handshake already answered")
        parsed = _parse_m1(message_one)
        nonce_b = os.urandom(NONCE_LEN)
        x25519 = X25519PrivateKey.generate()
        x25519_public = x25519.public_key().public_bytes_raw()
        try:
            kem_public = mlkem.MLKEM768PublicKey.from_public_bytes(parsed["kem_public"])
            peer_x = X25519PublicKey.from_public_bytes(parsed["x25519"])
            shared_kem, ciphertext = kem_public.encapsulate()
            shared_x = x25519.exchange(peer_x)
        except (TypeError, ValueError) as exc:
            raise HandshakeError("key agreement failed") from exc
        _require_len("ML-KEM ciphertext", ciphertext, KEM_CIPHERTEXT_LEN)
        _require_len("X25519 public key", x25519_public, X25519_LEN)
        transcript = _transcript(
            self._peer_public,
            self._identity.public_bytes,
            parsed["nonce"],
            parsed["x25519"],
            parsed["kem_public"],
            nonce_b,
            x25519_public,
            ciphertext,
        )
        signature = self._identity._sign(transcript, _CONTEXT_RESPONDER)
        send_key, receive_key = _derive(shared_x, shared_kem, transcript)
        # The responder transmits with the second key and receives with the first.
        self._keys = _HandshakeSecrets(send_key=receive_key, receive_key=send_key)
        self._transcript = transcript
        self._signature = signature
        self._responded = True
        return b"".join((MAGIC, bytes((2,)), nonce_b, x25519_public, ciphertext, signature))

    def confirm(self, message_three: bytes) -> Session:
        if not self._responded or self._confirmed or self._keys is None:
            raise HandshakeError("handshake is not ready to confirm")
        if len(message_three) != _M3_LEN or not message_three.startswith(MAGIC + bytes((3,))):
            raise HandshakeError("third handshake message was rejected")
        signature = message_three[len(MAGIC) + 1 :]
        _verify(
            self._peer_public,
            signature,
            self._transcript + self._signature,
            _CONTEXT_INITIATOR,
        )
        self._confirmed = True
        keys = self._keys
        self._keys = None
        return Session(keys.send_key, keys.receive_key, 1)


def connect() -> tuple[Session, Session]:
    """Generate two identities, complete the handshake, and return both sessions."""
    initiator_id = Identity.generate()
    responder_id = Identity.generate()
    initiator = Initiator(initiator_id, responder_id.public_bytes)
    responder = Responder(responder_id, initiator_id.public_bytes)
    message_one = initiator.start()
    message_two = responder.respond(message_one)
    message_three, initiator_session = initiator.finish(message_two)
    responder_session = responder.confirm(message_three)
    return initiator_session, responder_session


def _parse_m1(message: bytes) -> dict[str, bytes]:
    if len(message) != _M1_LEN or not message.startswith(MAGIC + bytes((1,))):
        raise HandshakeError("first handshake message was rejected")
    cursor = len(MAGIC) + 1
    nonce = message[cursor : cursor + NONCE_LEN]
    cursor += NONCE_LEN
    x25519 = message[cursor : cursor + X25519_LEN]
    cursor += X25519_LEN
    kem_public = message[cursor : cursor + KEM_PUBLIC_LEN]
    return {"nonce": nonce, "x25519": x25519, "kem_public": kem_public}


def _parse_m2(message: bytes) -> dict[str, bytes]:
    if len(message) != _M2_LEN or not message.startswith(MAGIC + bytes((2,))):
        raise HandshakeError("second handshake message was rejected")
    cursor = len(MAGIC) + 1
    nonce = message[cursor : cursor + NONCE_LEN]
    cursor += NONCE_LEN
    x25519 = message[cursor : cursor + X25519_LEN]
    cursor += X25519_LEN
    ciphertext = message[cursor : cursor + KEM_CIPHERTEXT_LEN]
    cursor += KEM_CIPHERTEXT_LEN
    signature = message[cursor : cursor + SIGNATURE_LEN]
    return {"nonce": nonce, "x25519": x25519, "ciphertext": ciphertext, "signature": signature}

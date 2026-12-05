# Security

Frontier Radio is a simulated radio link. It shows a complete composition of standard
cryptographic primitives and a standard error-correcting code. It does not transmit radio
energy, and it is not a substitute for TLS.

## Primitives

| Role | Primitive |
| --- | --- |
| Elliptic-curve exchange | X25519 (RFC 7748), ephemeral |
| Post-quantum encapsulation | ML-KEM-768 (FIPS 203), ephemeral |
| Authentication | ML-DSA-65 (FIPS 204), long-term signing keys |
| Key derivation | HKDF-SHA-384 (RFC 5869) |
| Records | AES-256-GCM (NIST SP 800-38D) |

All of these come from the `cryptography` package, which calls OpenSSL. This repository
does not implement its own cipher, signature, or key-encapsulation arithmetic.

## What the handshake commits to

Each party must already know the other party's ML-DSA-65 public key. The transcript binds
both public keys, both X25519 ephemeral keys, the ML-KEM ephemeral public key, the ML-KEM
ciphertext, and both nonces. Each side signs that transcript with a distinct context
string. Traffic keys are released only after the peer signature verifies.

Records carry a counter. The counter is the nonce, together with a direction prefix, and
it is also bound in the associated data. Replayed, reordered, truncated, or reflected
records fail authentication and are not returned as plaintext. A rejected record does
not move the receiver's counter. The sender has already consumed that counter by
sealing, so the session stops there and the next message needs a new handshake.

## Limits

* A stolen long-term signing key lets the thief authenticate new sessions as that party.
* Frame length is visible. There is no padding policy beyond the coding tail.
* The protocol has not been standardized and has not been validated under FIPS.
* Channel results are Monte Carlo simulations of additive white Gaussian noise. They are
  not measurements of physical range.
* Do not point this demonstration at a real network and treat it as a production tunnel.

Report a defect in the composition, the framing, or the tests by opening an issue on the
public repository. Do not open an issue that contains a private key or a shared secret.

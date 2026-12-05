# Frontier Radio

A simulated radio link that seals each frame with hybrid encryption, encodes it with the
CCSDS rate-1/2 convolutional code, and recovers it with a soft-decision Viterbi decoder.

Nothing in this repository is a hardware result. No transmitter is operated, no radio
energy is radiated, and no physical range is measured. The channel is additive white
Gaussian noise, and the cryptography is a documented composition of standard primitives.

```text
plaintext
  -> AES-256-GCM record
  -> rate-1/2 convolutional code (generators 171 and 133, octal)
  -> BPSK, symbol energy 1
  -> complex AWGN
  -> soft Viterbi
  -> AES-256-GCM open
  -> plaintext, or a rejected frame
```

## Quick start

```bash
uv sync
uv run frontier-radio demo
uv run frontier-radio bench
uv run pytest
```

`demo` completes a fresh handshake and sends one sentence at 4 dB Es/N0. `bench`
counts block errors for the convolutional code and for a repetition code that also
spends two channel uses on each information bit. The convolutional encoder adds a
six-bit zero tail on top of that.

One seeded run of the default bench on the locked NumPy 2.5.5 generator, which you can
regenerate with the command above:

```text
Frontier Radio block-error comparison
Es/N0 2.0 dB, 24 blocks of 192 bits, seed 0
Both codes use two channel symbols per information bit.
  convolutional: 0 block errors
  repetition-2:  12 block errors
```

## Cryptography

| Role | Primitive |
| --- | --- |
| Elliptic-curve exchange | X25519, ephemeral |
| Post-quantum encapsulation | ML-KEM-768 (FIPS 203), ephemeral |
| Signatures | ML-DSA-65 (FIPS 204), long-term keys pinned out of band |
| Key derivation | HKDF-SHA-384 |
| Records | AES-256-GCM, monotonic counter, direction bound into the nonce |

The arithmetic comes from the `cryptography` package. This repository does not contain
a private cipher. A record that is altered, replayed, reordered, or reflected is
rejected. A frame that the Viterbi decoder does not restore exactly is rejected by
AES-256-GCM as well, so a noisy failure becomes a drop rather than a corrupted payload.
The sender's counter has already moved, so that session stops and the next message
needs a new handshake.

This is a demonstration protocol. It is not TLS, and it is not a FIPS-validated module.
See [SECURITY.md](SECURITY.md) for the threat model and the limits.

## Coding

The code is the published CCSDS / NASA standard: constraint length 7, rate 1/2,
generators `171` and `133` in octal, zero-tail termination. The most significant bit of
each generator taps the current input bit. Log-likelihood ratios follow
`log P(bit = 0) / P(bit = 1)`. Bit `0` is modulated to `+1`.

The bench comparison is one seeded run, not a confidence interval. Treat the printed
counts as a demonstration you can regenerate with the same seed.

## Layout

| Path | Contents |
| --- | --- |
| `src/frontier_radio/crypto.py` | Handshake and AES-256-GCM records |
| `src/frontier_radio/coding.py` | Convolutional encoder, Viterbi decoder, repetition baseline |
| `src/frontier_radio/modem.py` | BPSK modulation and soft demodulation |
| `src/frontier_radio/channel.py` | Complex AWGN |
| `src/frontier_radio/link.py` | One sealed frame across the simulated channel |
| `src/frontier_radio/cli.py` | `demo` and `bench` |
| `tests/` | Round trip, correction, tamper, replay, and rejection |

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

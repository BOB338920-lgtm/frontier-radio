"""Command line for the Frontier Radio demonstration."""

from __future__ import annotations

import argparse
import sys

import numpy as np

from frontier_radio.crypto import AuthenticationError, connect
from frontier_radio.link import block_errors, deliver

DEFAULT_MESSAGE = "Frontier Radio: this simulated transmission is authenticated and coded."


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="frontier-radio",
        description=(
            "Simulated secure radio link: hybrid encryption, a convolutional code, "
            "and a soft Viterbi decoder."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    demo = sub.add_parser("demo", help="send one authenticated message through noise")
    demo.add_argument("--message", default=DEFAULT_MESSAGE, help="plaintext to protect and send")
    demo.add_argument(
        "--snr", type=float, default=4.0, help="Es/N0 of the simulated channel, in dB"
    )
    demo.add_argument("--seed", type=int, default=0, help="seed for the channel noise")

    bench = sub.add_parser("bench", help="compare the convolutional code with repetition")
    bench.add_argument("--snr", type=float, default=2.0, help="Es/N0 in dB")
    bench.add_argument("--blocks", type=int, default=24, help="number of information blocks")
    bench.add_argument("--bits", type=int, default=192, help="information bits in each block")
    bench.add_argument(
        "--seed", type=int, default=0, help="seed for the information bits and the noise"
    )

    args = parser.parse_args(argv)
    if args.command == "demo":
        return _demo(args.message, args.snr, args.seed)
    return _bench(args.snr, args.blocks, args.bits, args.seed)


def _demo(message: str, esn0_db: float, seed: int) -> int:
    plaintext = message.encode("utf-8")
    initiator, responder = connect()
    print("Frontier Radio")
    print(f"suite: {initiator.suite}")
    print("code:  CCSDS rate 1/2, constraint length 7, soft Viterbi")
    print(f"Es/N0: {esn0_db:.1f} dB")
    try:
        recovered = deliver(
            initiator,
            responder,
            plaintext,
            esn0_db,
            np.random.default_rng(seed),
        )
    except AuthenticationError:
        print("authentication: rejected")
        print("The decoder output was not the authentic record, so the frame was dropped.")
        return 1
    print(f"recovered: {recovered.decode('utf-8')}")
    print("authentication: accepted")
    return 0


def _bench(esn0_db: float, blocks: int, block_bits: int, seed: int) -> int:
    if blocks < 1 or block_bits < 1:
        print("blocks and bits must be positive", file=sys.stderr)
        return 2
    coded, repeated = block_errors(
        esn0_db, blocks=blocks, block_bits=block_bits, seed=seed
    )
    print("Frontier Radio block-error comparison")
    print(f"Es/N0 {esn0_db:.1f} dB, {blocks} blocks of {block_bits} bits, seed {seed}")
    print("Both codes use two channel symbols per information bit.")
    print(f"  convolutional: {coded} block errors")
    print(f"  repetition-2:  {repeated} block errors")
    return 0

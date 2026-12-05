"""Frontier Radio: a simulated secure radio link."""

from frontier_radio.channel import awgn
from frontier_radio.coding import decode, encode
from frontier_radio.crypto import Identity, Initiator, Responder, Session, connect
from frontier_radio.link import deliver
from frontier_radio.modem import demodulate, modulate

__version__ = "1.0.0"
__all__ = [
    "Identity",
    "Initiator",
    "Responder",
    "Session",
    "awgn",
    "connect",
    "decode",
    "deliver",
    "demodulate",
    "encode",
    "modulate",
]

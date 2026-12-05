"""Command line demonstration."""

from __future__ import annotations

from frontier_radio.cli import main


def test_demo_accepts_the_default_message() -> None:
    assert main(["demo", "--snr", "4", "--seed", "0"]) == 0


def test_demo_rejects_a_hopeless_channel() -> None:
    assert main(["demo", "--snr", "-12", "--seed", "1", "--message", "short"]) == 1


def test_bench_prints_both_codes(capsys: object) -> None:
    assert main(["bench", "--snr", "2", "--blocks", "4", "--bits", "64", "--seed", "0"]) == 0
    captured = capsys.readouterr()  # type: ignore[attr-defined]
    assert "convolutional:" in captured.out
    assert "repetition-2:" in captured.out

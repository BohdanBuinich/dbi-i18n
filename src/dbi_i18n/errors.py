"""Exceptions raised while inspecting or patching a binary."""

from __future__ import annotations


class BinaryFormatError(ValueError):
    """The input file or a structure discovered inside it is invalid."""


class AddressRangeError(ValueError):
    """An encoded branch or patch address falls outside its valid range."""

    def __init__(self, address: int, message: str) -> None:
        formatted = f"-0x{-address:x}" if address < 0 else f"0x{address:x}"
        super().__init__(f"{message}: {formatted}")
        self.address = address

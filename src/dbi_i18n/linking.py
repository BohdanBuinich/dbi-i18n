"""Encode and apply AArch64 branch-with-link patches."""

from __future__ import annotations

import struct

from . import log
from .errors import AddressRangeError, BinaryFormatError

INSTRUCTION_SIZE = 4
BL_OPCODE = 0x94000000
BL_IMMEDIATE_MASK = 0x03FFFFFF
BL_IMMEDIATE_BITS = 26


def encode_branch_link(instruction_address: int, target_address: int) -> int:
    """Encode an AArch64 ``bl`` instruction."""
    if instruction_address & (INSTRUCTION_SIZE - 1) or target_address & (INSTRUCTION_SIZE - 1):
        raise AddressRangeError(target_address, "BL addresses must be 4-byte aligned")
    offset = (target_address - instruction_address) // INSTRUCTION_SIZE
    if not -(1 << (BL_IMMEDIATE_BITS - 1)) <= offset < (1 << (BL_IMMEDIATE_BITS - 1)):
        raise AddressRangeError(offset, "BL offset out of +/-128 MiB range")
    return BL_OPCODE | (offset & BL_IMMEDIATE_MASK)


def validate_instruction(data: bytes, address: int, expected: int, name: str) -> None:
    if address < 0 or address + INSTRUCTION_SIZE > len(data):
        raise BinaryFormatError(f"{name} address is outside the NRO: 0x{address:x}")
    actual = struct.unpack_from("<I", data, address)[0]
    log.step(f"{name} site 0x{address:x}: original instruction = 0x{actual:08x}")
    if actual != expected:
        raise BinaryFormatError(
            f"Unexpected {name} instruction at 0x{address:x}: "
            f"got 0x{actual:08x}, expected 0x{expected:08x}"
        )


def write_branch_link(data: bytearray, address: int, target: int, name: str) -> None:
    instruction = encode_branch_link(address, target)
    struct.pack_into("<I", data, address, instruction)
    log.step(f"Patched {name} @ 0x{address:x} -> BL 0x{target:x} (0x{instruction:08x})")

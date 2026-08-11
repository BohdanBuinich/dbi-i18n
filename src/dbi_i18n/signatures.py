"""Byte-pattern signatures identifying DBI's core helper functions."""

from __future__ import annotations

from dataclasses import dataclass

from .errors import BinaryFormatError


@dataclass(frozen=True, slots=True)
class Signature:
    """Byte pattern and its offset from the function entry point."""

    function_offset: int
    pattern: bytes


SIGNATURES: dict[str, tuple[Signature, ...]] = {
    # The read helper signature starts 16 bytes into its function prologue.
    "read_file": (
        Signature(
            16,
            bytes.fromhex(
                "63602091"  # add x3, x3, #0x818
                "f35301a9"  # stp x19, x20, [sp, #0x10]
                "f30308aa"  # mov x19, x8
                "f40301aa"  # mov x20, x1
                "f55b02a9"  # stp x21, x22, [sp, #0x20]
                "f50300aa"  # mov x21, x0
            ),
        ),
    ),
    "create_file": (
        Signature(
            0,
            bytes.fromhex(
                "e90300aa"  # mov x9, x0
                "060080d2"  # mov x6, #0
                "fd7bbca9"  # stp x29, x30, [sp, #-0x40]!
                "000080d2"  # mov x0, #0
            ),
        ),
    ),
    "open_file": (
        Signature(
            0,
            bytes.fromhex(
                "04018052"  # mov w4, #8
                "bff6ff17"  # b implementation
                "00000000"  # zero padding
                "00000000"
            ),
        ),
    ),
    "set_file_size": (
        Signature(
            0,
            bytes.fromhex(
                "fd7bbda9"  # stp x29, x30, [sp, #-0x30]!
                "fd030091"  # mov x29, sp
                "e80300aa"  # mov x8, x0
                "e30301aa"  # mov x3, x1
            ),
        ),
    ),
    "write_file": (
        Signature(
            0,
            bytes.fromhex(
                "fd7bbaa9"  # stp x29, x30, [sp, #-0x60]!
                "fd030091"  # mov x29, sp
                "e80300aa"  # mov x8, x0
                "f35301a9"  # stp x19, x20, [sp, #0x10]
            ),
        ),
    ),
    # Common sequence: mov x29, sp; ldr process state; save x19/x20; mov x19, x0.
    # Only the process-state field offset varies between builds.
    "close_handle": (
        Signature(8, bytes.fromhex("fd030091" "21d84eb9" "f35301a9" "f30300aa")),
        Signature(8, bytes.fromhex("fd030091" "21184fb9" "f35301a9" "f30300aa")),
        Signature(8, bytes.fromhex("fd030091" "21384fb9" "f35301a9" "f30300aa")),
    ),
    "malloc": (
        Signature(
            0,
            bytes.fromhex(
                "fd7bbea9"  # stp x29, x30, [sp, #-0x20]!
                "fd030091"  # mov x29, sp
                "e00f00f9"  # str x0, [sp, #0x18]
                "1f7c00f1"  # cmp x0, #0x1f
            ),
        ),
    ),
    "free": (
        Signature(
            0,
            bytes.fromhex(
                "fd7bbea9"  # stp x29, x30, [sp, #-0x20]!
                "fd030091"  # mov x29, sp
                "e00f00f9"  # str x0, [sp, #0x18]
                "3d620094"  # bl allocator implementation
            ),
        ),
    ),
    "memcpy": (
        Signature(
            0,
            bytes.fromhex(
                "5f2403d5"  # bti c
                "2400028b"  # add x4, x1, x2
                "0500028b"  # add x5, x0, x2
                "5f0002f1"  # cmp x2, #0x80
            ),
        ),
    ),
}

CORE_HELPERS = ("read_file", "malloc", "free", "memcpy")
DEBUG_FILE_HELPERS = ("create_file", "open_file", "set_file_size", "write_file", "close_handle")


def read_instruction(data: bytes, offset: int) -> int:
    """Read one little-endian AArch64 instruction."""
    return int.from_bytes(data[offset : offset + 4], "little")


def signature_hits(data: bytes, name: str) -> list[int]:
    """Return all function entries matched by one signature group."""
    hits: set[int] = set()
    for signature in SIGNATURES[name]:
        position = 0
        while (match := data.find(signature.pattern, position)) >= 0:
            hits.add(match - signature.function_offset)
            position = match + 1
    return sorted(hits)


def unique_signature(data: bytes, name: str) -> int:
    """Resolve exactly one function entry for a named signature group."""
    hits = signature_hits(data, name)
    if len(hits) != 1:
        detail = (
            "not found" if not hits else f"ambiguous: {', '.join(hex(hit) for hit in hits)}"
        )
        raise BinaryFormatError(f"Could not auto-detect DBI address for {name}: {detail}")
    return hits[0]

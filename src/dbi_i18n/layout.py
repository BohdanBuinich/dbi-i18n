"""File-section layout and code-cave discovery."""

from __future__ import annotations

from dataclasses import dataclass

from . import log
from .errors import BinaryFormatError
from .header import NroSections, parse_header
from .structures import RuntimeStorageAddresses

BSS_STORAGE_MARGIN = 48
CODE_ALIGNMENT = 8

# Runtime BSS layout relative to the reserved base address:
#   +0x00  u32 recursion lock
#   +0x04  u32 invalid-table retry count
#   +0x08  u64 state-ready sentinel: gates a one-time zero of lock/retry so
#          launcher-dependent leftover memory can never be mistaken for a
#          valid lock or exhausted retry count
#   +0x10  u64 initialized sentinel: set once a table has loaded
#   +0x18  u64 persistent table pointer
#
# Only lock/retry/state-ready need explicit self-initialization: initialized
# and table pointer are already safe when uninitialized, since they are only
# trusted after the state-ready-gated initialized sentinel matches exactly.


@dataclass(frozen=True, slots=True)
class PatchLayout:
    """File sections, virtual BSS extent, and reserved runtime state."""

    sections: NroSections
    text_end: int
    data_start: int
    data_end: int
    bss_end: int
    runtime_storage: RuntimeStorageAddresses


def bss_storage_addresses(sections: NroSections) -> RuntimeStorageAddresses:
    """Reserve aligned BSS slots without extending the NRO file image.

    The state occupies 32 bytes near the end of BSS: a 32-bit recursion lock,
    a 32-bit invalid-table retry count, an 8-byte state-ready sentinel, an
    8-byte initialized sentinel, and an 8-byte pointer to the persistent
    translation table. This region is never explicitly cleared by DBI's own
    startup code, so it may hold leftover memory from a launcher's previous
    homebrew; the hook self-initializes lock/retry at runtime instead of
    relying on it being zero.
    """
    if sections.bss_size < BSS_STORAGE_MARGIN:
        raise BinaryFormatError(f"BSS is too small for runtime state: {sections.bss_size} bytes")
    bss_end = sections.data_offset + sections.data_size + sections.bss_size
    base = (bss_end - BSS_STORAGE_MARGIN) & ~(CODE_ALIGNMENT - 1)
    return RuntimeStorageAddresses(
        lock=base,
        retry_count=base + 4,
        state_ready=base + 8,
        initialized=base + 16,
        table_pointer=base + 24,
        end=base + 32,
    )


def resolve(data: bytes) -> PatchLayout:
    """Parse section boundaries and reserve runtime state addresses."""
    sections = parse_header(data)
    if sections is None:
        raise BinaryFormatError("Failed to parse NRO header")
    data_end = sections.data_offset + sections.data_size
    return PatchLayout(
        sections=sections,
        text_end=sections.text_offset + sections.text_size,
        data_start=sections.data_offset,
        data_end=data_end,
        bss_end=data_end + sections.bss_size,
        runtime_storage=bss_storage_addresses(sections),
    )


def find_text_code_cave(data: bytes, text_end: int, minimum_size: int) -> int:
    """Find aligned zero-filled space at the end of the text section."""
    if not 0 < text_end <= len(data):
        raise BinaryFormatError(f"Invalid text-section end: 0x{text_end:x}")
    if minimum_size < 0:
        raise BinaryFormatError(f"Invalid minimum code-cave size: {minimum_size}")
    position = text_end - 1
    while position >= 0 and data[position] == 0:
        position -= 1
    start = (position + CODE_ALIGNMENT) & ~(CODE_ALIGNMENT - 1)
    available = text_end - start
    if available < minimum_size:
        raise BinaryFormatError(f"Not enough text space: {available} < {minimum_size} bytes")
    return start


def log_layout(layout: PatchLayout) -> None:
    storage = layout.runtime_storage
    log.step(f".text:   0x0-0x{layout.text_end:x}")
    log.step(
        f".rodata: 0x{layout.sections.ro_offset:x}-"
        f"0x{layout.sections.ro_offset + layout.sections.ro_size:x}"
    )
    log.step(f".data:   0x{layout.data_start:x}-0x{layout.data_end:x}")
    log.step(f"BSS:     0x{layout.data_end:x}-0x{layout.bss_end:x}")
    log.step(
        f"BSS table: lock=0x{storage.lock:x} retry=0x{storage.retry_count:x} "
        f"state_ready=0x{storage.state_ready:x} init=0x{storage.initialized:x} "
        f"ptr=0x{storage.table_pointer:x}"
    )

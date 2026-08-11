"""Nintendo Switch NRO0 header parser."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path

from . import log

MAGIC = b"NRO0"
HEADER_SIZE = 0x40
MAGIC_OFFSET = 0x10
FILE_SIZE_OFFSET = 0x18
SECTIONS_OFFSET = 0x20
SECTION_FIELD_COUNT = 7


@dataclass(frozen=True, slots=True)
class NroSections:
    """File-relative NRO section layout."""

    text_offset: int
    text_size: int
    ro_offset: int
    ro_size: int
    data_offset: int
    data_size: int
    bss_size: int
    file_size: int


def parse_header(data: bytes) -> NroSections | None:
    """Parse the fixed NRO0 header, returning ``None`` for invalid data."""
    if len(data) < HEADER_SIZE or data[MAGIC_OFFSET : MAGIC_OFFSET + len(MAGIC)] != MAGIC:
        return None

    file_size = struct.unpack_from("<I", data, FILE_SIZE_OFFSET)[0]
    text_offset, text_size, ro_offset, ro_size, data_offset, data_size, bss_size = (
        struct.unpack_from(f"<{SECTION_FIELD_COUNT}I", data, SECTIONS_OFFSET)
    )
    sections = NroSections(
        text_offset=text_offset,
        text_size=text_size,
        ro_offset=ro_offset,
        ro_size=ro_size,
        data_offset=data_offset,
        data_size=data_size,
        bss_size=bss_size,
        file_size=file_size,
    )
    log.debug(
        f"NRO sections: text=0x{text_offset:x}-0x{text_offset + text_size:x}, "
        f"rodata=0x{ro_offset:x}-0x{ro_offset + ro_size:x}, "
        f"data=0x{data_offset:x}-0x{data_offset + data_size:x}"
    )
    return sections


def parse_file(path: Path) -> NroSections | None:
    """Read and parse an NRO header from ``path``."""
    with path.open("rb") as stream:
        return parse_header(stream.read(HEADER_SIZE))

"""Nintendo Switch NRO0 header parser."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path

from . import log


NRO_MAGIC = b"NRO0"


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


def parse_nro_header(data: bytes) -> NroSections | None:
    """Parse the fixed NRO0 header, returning ``None`` for invalid data."""
    if len(data) < 0x40 or data[0x10:0x14] != NRO_MAGIC:
        return None

    file_size = struct.unpack_from("<I", data, 0x18)[0]
    text_offset, text_size, ro_offset, ro_size, data_offset, data_size, bss_size = (
        struct.unpack_from("<7I", data, 0x20)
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


def parse_nro_file(path: Path) -> NroSections | None:
    """Read and parse an NRO header from ``path``."""
    with path.open("rb") as stream:
        return parse_nro_header(stream.read(0x80))

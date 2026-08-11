"""Read and rewrite the NACP metadata appended to an NRO via ASET."""

from __future__ import annotations

import struct

from . import log
from .header import FILE_SIZE_OFFSET

ASET_MAGIC = b"ASET"
ASET_HEADER_SIZE = 0x28
ASET_NACP_OFFSET_FIELD = 0x18
ASET_NACP_SIZE_FIELD = 0x20

NACP_LANGUAGE_COUNT = 16
NACP_LANGUAGE_ENTRY_SIZE = 0x300
NACP_AUTHOR_OFFSET = 0x200
NACP_AUTHOR_SIZE = 0x100
NACP_VERSION_OFFSET = 0x3060
NACP_VERSION_SIZE = 0x10


def locate(data: bytes | bytearray) -> tuple[int, int] | None:
    """Return the NACP offset and size from ASET metadata when valid."""
    if len(data) < FILE_SIZE_OFFSET + 4:
        return None
    nro_size = struct.unpack_from("<I", data, FILE_SIZE_OFFSET)[0]
    if nro_size + ASET_HEADER_SIZE > len(data) or data[nro_size : nro_size + 4] != ASET_MAGIC:
        return None

    nacp_offset = struct.unpack_from("<Q", data, nro_size + ASET_NACP_OFFSET_FIELD)[0]
    nacp_size = struct.unpack_from("<Q", data, nro_size + ASET_NACP_SIZE_FIELD)[0]
    nacp = nro_size + nacp_offset
    required_size = NACP_VERSION_OFFSET + NACP_VERSION_SIZE
    if nacp_size < required_size or nacp + nacp_size > len(data):
        return None
    return nacp, nacp_size


def read_version(data: bytes | bytearray) -> str | None:
    """Read the display version from valid NACP metadata."""
    location = locate(data)
    if location is None:
        return None
    nacp, _ = location

    version_start = nacp + NACP_VERSION_OFFSET
    return (
        bytes(data[version_start : version_start + NACP_VERSION_SIZE])
        .split(b"\0")[0]
        .decode("utf-8", errors="replace")
    )


def patch_author(data: bytearray, author: str = "patched") -> str:
    """Set the NACP author in every language slot and return its version."""
    location = locate(data)
    if location is None:
        return "unknown"
    nacp, _ = location
    version = read_version(data) or "unknown"

    encoded_author = author.encode("utf-8") + b"\0"
    for language in range(NACP_LANGUAGE_COUNT):
        offset = nacp + language * NACP_LANGUAGE_ENTRY_SIZE + NACP_AUTHOR_OFFSET
        data[offset : offset + NACP_AUTHOR_SIZE] = b"\0" * NACP_AUTHOR_SIZE
        data[offset : offset + len(encoded_author)] = encoded_author

    log.step(f'Patched NACP: version={version}, author="{author}"')
    return version

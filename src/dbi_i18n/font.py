"""Discover, modify, and repack DBI's embedded bitmap font."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass

import zstandard

from .errors import BinaryFormatError

ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
GLYPH_SIZE = 32
GLYPH_COUNT = 65_536
FONT_SIZE = GLYPH_SIZE * GLYPH_COUNT
COMPRESSION_LEVEL = 18

MIRRORED_GLYPHS = (
    (0x042D, 0x0404),  # Cyrillic capital E -> Ukrainian capital Ye
    (0x044D, 0x0454),  # Cyrillic small e -> Ukrainian small ye
)
COPIED_GLYPHS = (
    (0x0049, 0x0406),  # Latin I -> Ukrainian capital I
    (0x0069, 0x0456),  # Latin i -> Ukrainian small i
    (0x00CF, 0x0407),  # Latin I with diaeresis -> Ukrainian capital Yi
    (0x00EF, 0x0457),  # Latin i with diaeresis -> Ukrainian small yi
)
UKRAINIAN_CODEPOINTS = frozenset(destination for _, destination in MIRRORED_GLYPHS + COPIED_GLYPHS)


@dataclass(frozen=True, slots=True)
class CompressedFont:
    """One embedded Zstandard frame containing a DBI bitmap font."""

    offset: int
    compressed_size: int
    raw: bytes
    has_checksum: bool


def _zstd_offsets(data: bytes | bytearray) -> Iterator[int]:
    start = 0
    while True:
        offset = data.find(ZSTD_MAGIC, start)
        if offset < 0:
            return
        yield offset
        start = offset + 1


def _decompress_frame(data: bytes | bytearray, offset: int) -> CompressedFont | None:
    source = bytes(data[offset:])
    try:
        decompressor = zstandard.ZstdDecompressor().decompressobj()
        raw = decompressor.decompress(source)
        if not decompressor.eof or len(raw) != FONT_SIZE:
            return None
        parameters = zstandard.get_frame_parameters(source)
    except zstandard.ZstdError:
        return None

    compressed_size = len(source) - len(decompressor.unused_data)
    return CompressedFont(offset, compressed_size, raw, parameters.has_checksum)


def find_embedded_font(data: bytes | bytearray) -> CompressedFont | None:
    """Find the unique Zstandard frame containing a 2 MiB DBI bitmap font."""
    matches = [
        frame
        for offset in _zstd_offsets(data)
        if (frame := _decompress_frame(data, offset)) is not None
    ]
    if len(matches) > 1:
        offsets = ", ".join(f"0x{frame.offset:x}" for frame in matches)
        raise BinaryFormatError(f"Embedded bitmap font is ambiguous: {offsets}")
    return matches[0] if matches else None


def _glyph_offset(codepoint: int) -> int:
    if not 0 <= codepoint < GLYPH_COUNT:
        raise BinaryFormatError(f"Glyph codepoint is outside the BMP: U+{codepoint:X}")
    return codepoint * GLYPH_SIZE


def copy_glyph(font: bytearray, source: int, destination: int) -> None:
    """Copy one 16x16 glyph slot to another."""
    source_offset = _glyph_offset(source)
    destination_offset = _glyph_offset(destination)
    font[destination_offset : destination_offset + GLYPH_SIZE] = font[
        source_offset : source_offset + GLYPH_SIZE
    ]


def _reverse_16_bits(value: int) -> int:
    value = ((value & 0x5555) << 1) | ((value >> 1) & 0x5555)
    value = ((value & 0x3333) << 2) | ((value >> 2) & 0x3333)
    value = ((value & 0x0F0F) << 4) | ((value >> 4) & 0x0F0F)
    return ((value & 0x00FF) << 8) | ((value >> 8) & 0x00FF)


def copy_mirrored_glyph(font: bytearray, source: int, destination: int) -> None:
    """Copy a glyph while mirroring each little-endian 16-bit row."""
    source_offset = _glyph_offset(source)
    destination_offset = _glyph_offset(destination)
    for row in range(16):
        source_row = source_offset + row * 2
        destination_row = destination_offset + row * 2
        value = int.from_bytes(font[source_row : source_row + 2], "little")
        font[destination_row : destination_row + 2] = _reverse_16_bits(value).to_bytes(2, "little")


def patch_ukrainian_glyphs(font: bytes) -> bytes:
    """Derive Ukrainian glyphs from equivalent glyphs already in the font."""
    if len(font) != FONT_SIZE:
        raise BinaryFormatError(f"Unexpected bitmap font size: {len(font)}")

    patched = bytearray(font)
    for source, destination in MIRRORED_GLYPHS:
        copy_mirrored_glyph(patched, source, destination)
    for source, destination in COPIED_GLYPHS:
        copy_glyph(patched, source, destination)
    return bytes(patched)


def _compress_font(font: bytes, checksum: bool) -> bytes:
    return zstandard.ZstdCompressor(
        level=COMPRESSION_LEVEL,
        write_checksum=checksum,
        write_content_size=True,
    ).compress(font)


def patch_ukrainian_font(data: bytearray) -> bool:
    """Patch Ukrainian glyphs in the NRO's embedded DBI bitmap font."""
    embedded = find_embedded_font(data)
    if embedded is None:
        return False

    patched_font = patch_ukrainian_glyphs(embedded.raw)
    if patched_font == embedded.raw:
        return True

    compressed = _compress_font(patched_font, embedded.has_checksum)
    if len(compressed) > embedded.compressed_size:
        raise BinaryFormatError(
            "Patched font does not fit its compressed frame slot: "
            f"{len(compressed)} > {embedded.compressed_size} bytes"
        )

    start = embedded.offset
    data[start : start + len(compressed)] = compressed

    # Verify the bytes that will be consumed at runtime. Any unused tail belongs
    # to the old frame and is intentionally left untouched.
    verified = _decompress_frame(data, start)
    if verified is None or verified.raw != patched_font:
        raise BinaryFormatError("Repacked font failed verification")
    return True

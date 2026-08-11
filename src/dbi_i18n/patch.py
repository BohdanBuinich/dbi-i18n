"""End-to-end workflow patching one NRO for runtime translation."""

from __future__ import annotations

from pathlib import Path

from . import log, nacp
from .asm import build_hook
from .errors import BinaryFormatError
from .font import patch_ukrainian_font
from .hooks import (
    LOADER_HOOK_INSTRUCTION,
    STRING_HOOK_INSTRUCTION,
    discover_addresses,
    log_addresses,
)
from .layout import find_text_code_cave, log_layout, resolve
from .linking import validate_instruction, write_branch_link
from .structures import DebugMode

SUPPORTED_DBI_VERSION = "898"


def patch_nro(
    nro_path: Path,
    output_path: Path,
    verbose: bool = False,
    debug_mode: DebugMode = DebugMode.NONE,
) -> None:
    """Patch one NRO to load an external translation table at runtime."""
    raw = nro_path.read_bytes()
    version = nacp.read_version(raw)
    if version != SUPPORTED_DBI_VERSION:
        detected = version or "unknown"
        raise BinaryFormatError(
            f"Unsupported DBI version: {detected}; expected {SUPPORTED_DBI_VERSION}"
        )
    log.step(f"DBI version: {version}")

    layout = resolve(raw)
    addresses = discover_addresses(raw, debug_mode)

    log_layout(layout)
    log_addresses(addresses, debug_mode)
    validate_instruction(raw, addresses.string_hook, STRING_HOOK_INSTRUCTION, "String hook")
    validate_instruction(raw, addresses.loader_hook, LOADER_HOOK_INSTRUCTION, "Loader hook")

    hook_address = find_text_code_cave(raw, layout.text_end, 512)
    available = layout.text_end - hook_address
    log.step(f"Hook code: 0x{hook_address:x} ({available} bytes free)")

    log.step("Building hook code with devkitA64...")
    hook = build_hook(
        hook_address,
        storage=layout.runtime_storage,
        addresses=addresses,
        debug_mode=debug_mode,
        verbose=verbose,
    )
    if len(hook.code) > available:
        raise ValueError(f"Hook code too large: {len(hook.code)} > {available}")
    log.step(f"Hook code size: {len(hook.code)} bytes")

    data = bytearray(raw)
    data[hook_address : hook_address + len(hook.code)] = hook.code
    write_branch_link(data, addresses.string_hook, hook_address, "string hook")
    write_branch_link(data, addresses.loader_hook, hook_address, "loader hook")

    nacp.patch_author(data)
    log.step("Patching font for Ukrainian glyphs...")
    if patch_ukrainian_font(data):
        log.done("Font patched successfully")
    else:
        log.warn("No supported embedded font found; Ukrainian glyphs may be missing")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(data)
    log.done(f"Saved: {output_path}  ({len(data)} bytes)")
    log.done("Done! Copy translation.bin to sdmc:/switch/DBI/translation.bin")

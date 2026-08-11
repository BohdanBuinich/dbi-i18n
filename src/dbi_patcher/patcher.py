"""High-level NRO patching workflow."""

from __future__ import annotations

import struct
from pathlib import Path

from . import log
from .runtime_hook import (
    DebugMode,
    EXPECTED_HOOK_INSTR,
    EXPECTED_LOADER_READY_INSTR,
    _log_dbi_addresses,
    _log_patch_layout,
    _patch_nacp_author,
    _resolve_patch_layout,
    _validate_patch_site,
    build_hook_code,
    discover_dbi_addresses,
    encode_bl,
    find_text_free,
)
from .font import patch_ukrainian_font


def patch_nro(
    nro_path: Path,
    output_path: Path,
    verbose: bool = False,
    debug_mode: DebugMode = DebugMode.NONE,
) -> None:
    """Patch one NRO to load an external translation table at runtime."""
    raw = nro_path.read_bytes()
    layout = _resolve_patch_layout(nro_path)
    addresses = discover_dbi_addresses(raw, debug_mode)

    _log_patch_layout(layout)
    _log_dbi_addresses(addresses, debug_mode)
    _validate_patch_site(raw, addresses.hook, EXPECTED_HOOK_INSTR, "String hook")
    _validate_patch_site(
        raw,
        addresses.loader_hook,
        EXPECTED_LOADER_READY_INSTR,
        "Loader hook",
    )

    hook_address = find_text_free(raw, layout.text_end, 512)
    available = layout.text_end - hook_address
    log.step(f"Hook code: 0x{hook_address:x} ({available} bytes free)")

    log.step("Building hook code with devkitA64...")
    hook = build_hook_code(
        hook_address,
        bss_addrs=layout.bss_addrs,
        addresses=addresses,
        debug_mode=debug_mode,
        verbose=verbose,
    )
    if len(hook.code) > available:
        raise ValueError(f"Hook code too large: {len(hook.code)} > {available}")
    log.step(f"Hook code size: {len(hook.code)} bytes")

    data = bytearray(raw)
    data[hook_address : hook_address + len(hook.code)] = hook.code
    _patch_branch(data, addresses.hook, hook_address, "epilogue")
    _patch_branch(data, addresses.loader_hook, hook_address, "loader")

    _patch_nacp_author(data)
    log.step("Patching font for Ukrainian glyphs...")
    if patch_ukrainian_font(data):
        log.done("Font patched successfully")
    else:
        log.warn("No supported embedded font found; Ukrainian glyphs may be missing")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(data)
    log.done(f"Saved: {output_path}  ({len(data)} bytes)")
    log.done("Done! Copy translation.bin to sdmc:/switch/DBI/translation.bin")


def _patch_branch(data: bytearray, address: int, target: int, label: str) -> None:
    instruction = encode_bl(address, target)
    struct.pack_into("<I", data, address, instruction)
    log.step(
        f"Patched {label} @ 0x{address:x} -> BL 0x{target:x} "
        f"(0x{instruction:08x})"
    )

"""Assemble, link, and extract the runtime hook using devkitA64."""

from __future__ import annotations

import subprocess
import tempfile
from pathlib import Path

from .. import log
from ..structures import DebugMode, HookBuild, PatchAddresses, RuntimeStorageAddresses
from .hook import generate_asm
from .linker import generate_linker_script

DEVKITPRO = Path("/opt/devkitpro")
DEVKIT_AS = DEVKITPRO / "devkitA64/bin/aarch64-none-elf-as"
DEVKIT_LD = DEVKITPRO / "devkitA64/bin/aarch64-none-elf-ld"
DEVKIT_OBJCOPY = DEVKITPRO / "devkitA64/bin/aarch64-none-elf-objcopy"
DEVKIT_OBJDUMP = DEVKITPRO / "devkitA64/bin/aarch64-none-elf-objdump"


def _run(command: list[str], failure_message: str) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode != 0:
        log.error(f"{failure_message}:\n{result.stderr}")
        raise RuntimeError(failure_message)
    return result


def build_hook(
    hook_address: int,
    storage: RuntimeStorageAddresses,
    addresses: PatchAddresses,
    debug_mode: DebugMode = DebugMode.NONE,
    verbose: bool = False,
) -> HookBuild:
    """Assemble, link, and extract the hook binary using devkitA64."""
    for tool in (DEVKIT_AS, DEVKIT_LD, DEVKIT_OBJCOPY, DEVKIT_OBJDUMP):
        if not tool.exists():
            raise FileNotFoundError(f"devkitA64 tool not found: {tool}")

    with tempfile.TemporaryDirectory(prefix="nro_hook_") as tmpdir:
        tmp = Path(tmpdir)
        asm_file = tmp / "hook.S"
        ld_file = tmp / "hook.ld"
        obj_file = tmp / "hook.o"
        elf_file = tmp / "hook.elf"
        bin_file = tmp / "hook.bin"

        asm_source = generate_asm(addresses, debug_mode=debug_mode)
        ld_source = generate_linker_script(hook_address, storage, addresses, debug_mode=debug_mode)

        asm_file.write_text(asm_source)
        ld_file.write_text(ld_source)

        if verbose:
            log.debug(f"--- hook.S ---\n{asm_source}")
            log.debug(f"--- hook.ld ---\n{ld_source}")

        _run([str(DEVKIT_AS), "-o", str(obj_file), str(asm_file)], "Assembly failed")
        _run(
            [str(DEVKIT_LD), "-T", str(ld_file), "-o", str(elf_file), str(obj_file)],
            "Link failed",
        )
        _run(
            [str(DEVKIT_OBJCOPY), "-O", "binary", "-j", ".text", str(elf_file), str(bin_file)],
            "objcopy failed",
        )

        if verbose:
            disassembly = subprocess.run(
                [str(DEVKIT_OBJDUMP), "-d", str(elf_file)],
                capture_output=True,
                text=True,
            )
            log.debug(f"--- Disassembly ---\n{disassembly.stdout}")

        return HookBuild(code=bin_file.read_bytes())

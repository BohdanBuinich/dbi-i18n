"""Locate DBI's runtime hook sites and resolve every patch address."""

from __future__ import annotations

from . import log
from .errors import BinaryFormatError
from .signatures import (
    CORE_HELPERS,
    DEBUG_FILE_HELPERS,
    read_instruction,
    unique_signature,
)
from .structures import DebugFileAddresses, DebugMode, PatchAddresses

STRING_HOOK_INSTRUCTION = 0xA8C37BFD  # ldp x29, x30, [sp], #0x30
LOADER_HOOK_INSTRUCTION = 0xF9403660  # ldr x0, [x19, #0x68]

INSTRUCTION_SIZE = 4
RET_INSTRUCTION = 0xD65F03C0
ADD_X0_X0_IMMEDIATE_MASK = 0xFFC003FF
ADD_X0_X0_IMMEDIATE = 0x91000000
ADRP_X0_MASK = 0x9F00001F
ADRP_X0 = 0x90000000
BL_OPCODE = 0b100101
BL_IMMEDIATE_MASK = 0x03FFFFFF
BL_IMMEDIATE_SIGN_BIT = 1 << 25
BL_IMMEDIATE_RANGE = 1 << 26
MIN_FS_CONTEXT_CALLERS = 50

STRING_HOOK_OFFSET = 0x44
LOADER_HOOK_OFFSET = INSTRUCTION_SIZE
CMP_X0_5 = 0xF100141F
CMP_X0_9 = 0xF100241F
BEQ_MASK = 0xFF00001F
BEQ_INSTRUCTION = 0x54000000
CBNZ_W0_MASK = 0xFF00001F
CBNZ_W0 = 0x35000000


def _ambiguity_detail(hits: list[int]) -> str:
    return "not found" if not hits else f"ambiguous: {', '.join(hex(hit) for hit in hits)}"


def find_fs_context(data: bytes) -> int:
    """Select the most frequently called ``adrp; add; ret`` context thunk.

    DBI uses one tiny thunk broadly to retrieve its filesystem context. Requiring
    many direct callers distinguishes it from unrelated global-address thunks.
    """
    candidates: list[int] = []
    for offset in range(2 * INSTRUCTION_SIZE, len(data) - INSTRUCTION_SIZE, INSTRUCTION_SIZE):
        if read_instruction(data, offset) != RET_INSTRUCTION:
            continue
        add = read_instruction(data, offset - INSTRUCTION_SIZE)
        adrp = read_instruction(data, offset - 2 * INSTRUCTION_SIZE)
        # Require `add x0, x0, #imm` followed by `adrp x0, ...`.
        if (
            add & ADD_X0_X0_IMMEDIATE_MASK == ADD_X0_X0_IMMEDIATE
            and adrp & ADRP_X0_MASK == ADRP_X0
        ):
            candidates.append(offset - 2 * INSTRUCTION_SIZE)

    callers = {address: 0 for address in candidates}
    candidate_set = set(candidates)
    for offset in range(0, len(data) - INSTRUCTION_SIZE, INSTRUCTION_SIZE):
        instruction = read_instruction(data, offset)
        if instruction >> 26 != BL_OPCODE:
            continue
        immediate = instruction & BL_IMMEDIATE_MASK
        if immediate & BL_IMMEDIATE_SIGN_BIT:
            immediate -= BL_IMMEDIATE_RANGE
        target = offset + immediate * INSTRUCTION_SIZE
        if target in candidate_set:
            callers[target] += 1

    if not callers:
        raise BinaryFormatError("Could not auto-detect DBI get_fs_context: no candidate thunks")
    address = max(callers, key=callers.__getitem__)
    if callers[address] < MIN_FS_CONTEXT_CALLERS:
        raise BinaryFormatError(
            "Could not auto-detect DBI get_fs_context: top context thunk "
            f"at 0x{address:x} has only {callers[address]} callers"
        )
    return address


def find_string_hook(data: bytes) -> int:
    """Find the return of the common UTF-8 ``std::string`` builder."""
    pattern = bytes.fromhex(
        "fd7bbda9"  # stp x29, x30, [sp, #-0x30]!
        "fd030091"  # mov x29, sp
        "e30300aa"  # mov x3, x0
        "e40301aa"  # mov x4, x1
        "e21700f9"  # str x2, [sp, #0x28]
        "5f3c00f1"  # cmp x2, #0xf
        "68020054"  # b.hi .Lheap
        "000040f9"  # ldr x0, [x0]
        "45040091"  # add x5, x2, #1
        "420100b4"  # cbz x2, .Lempty
        "e10304aa"  # mov x1, x4
        "e20305aa"  # mov x2, x5
    )
    hits: list[int] = []
    position = 0
    while (match := data.find(pattern, position)) >= 0:
        hits.append(match + STRING_HOOK_OFFSET)
        position = match + INSTRUCTION_SIZE
    hits = sorted(set(hits))
    if len(hits) != 1:
        raise BinaryFormatError(f"Could not auto-detect DBI string hook: {_ambiguity_detail(hits)}")
    return hits[0]


def find_loader_hook(data: bytes) -> int:
    """Find a stable SD-ready instruction before a command dispatch.

    The surrounding function checks SD debug-flag files and dispatches command
    types with ``cmp x0, #5; b.eq; cmp x0, #9``. Its preceding readiness check
    has already succeeded, so file access from this hook is late enough for
    launchers that mount ``sdmc:`` during startup.
    """
    hits: list[int] = []
    for offset in range(LOADER_HOOK_OFFSET, len(data) - 3 * INSTRUCTION_SIZE, INSTRUCTION_SIZE):
        if read_instruction(data, offset) != CMP_X0_5:
            continue
        if read_instruction(data, offset + INSTRUCTION_SIZE) & BEQ_MASK != BEQ_INSTRUCTION:
            continue
        if read_instruction(data, offset + 2 * INSTRUCTION_SIZE) != CMP_X0_9:
            continue
        hook = offset - LOADER_HOOK_OFFSET
        if read_instruction(data, hook) != LOADER_HOOK_INSTRUCTION:
            continue
        if read_instruction(data, hook - INSTRUCTION_SIZE) & CBNZ_W0_MASK != CBNZ_W0:
            continue
        hits.append(hook)

    if len(hits) != 1:
        raise BinaryFormatError(f"Could not auto-detect DBI loader hook: {_ambiguity_detail(hits)}")
    return hits[0]


def discover_addresses(data: bytes, debug_mode: DebugMode = DebugMode.NONE) -> PatchAddresses:
    helper_names = CORE_HELPERS + (DEBUG_FILE_HELPERS if debug_mode.writes_file else ())
    helpers = {name: unique_signature(data, name) for name in helper_names}
    string_hook = find_string_hook(data)
    loader_hook = find_loader_hook(data)
    debug_file = None
    if debug_mode.writes_file:
        debug_file = DebugFileAddresses(
            get_fs_context=find_fs_context(data),
            create_file=helpers["create_file"],
            open_file=helpers["open_file"],
            set_file_size=helpers["set_file_size"],
            write_file=helpers["write_file"],
            close_handle=helpers["close_handle"],
        )
    return PatchAddresses(
        read_file=helpers["read_file"],
        malloc=helpers["malloc"],
        free=helpers["free"],
        memcpy=helpers["memcpy"],
        string_hook=string_hook,
        string_resume=string_hook + 4,
        loader_hook=loader_hook,
        loader_resume=loader_hook + 4,
        debug_file=debug_file,
    )


def log_addresses(addresses: PatchAddresses, debug_mode: DebugMode) -> None:
    log.step(
        "DBI addresses: "
        f"hook=0x{addresses.string_hook:x}, loader=0x{addresses.loader_hook:x}, "
        f"read=0x{addresses.read_file:x}, debug={debug_mode.value}"
    )
    if not debug_mode.writes_file:
        return
    if addresses.debug_file is None:
        raise BinaryFormatError("File debug addresses were not discovered")
    log.step(
        f"Debug file helpers: open=0x{addresses.debug_file.open_file:x}, "
        f"write=0x{addresses.debug_file.write_file:x}"
    )

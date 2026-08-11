#!/usr/bin/env python3
"""
NRO Translation Patcher — patches a DBI NRO binary for SD-card-based translation.
"""

import struct
import subprocess
import tempfile
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path


from . import log
from .errors import DataError, InvalidAddressError
from .nro import NroSections, parse_nro_file


class DebugMode(StrEnum):
    NONE = "none"
    FILE = "file"
    CONSOLE = "console"
    BOTH = "both"

    def writes_file(self) -> bool:
        return self in (DebugMode.FILE, DebugMode.BOTH)

    def writes_console(self) -> bool:
        return self in (DebugMode.CONSOLE, DebugMode.BOTH)


@dataclass(frozen=True)
class DebugFileAddresses:
    """Resolved DBI filesystem helpers used by file-output debug mode."""

    get_fs_context: int
    create_file: int
    open_file: int
    set_file_size: int
    write_file: int
    close_handle: int


@dataclass(frozen=True)
class DbiPatchAddresses:
    """Resolved patch and helper addresses for one DBI NRO."""

    read_file: int
    malloc: int
    free: int
    memcpy: int
    hook: int
    hook_resume: int
    loader_hook: int
    loader_resume: int
    debug_file: DebugFileAddresses | None = None


@dataclass(frozen=True)
class AddressSignature:
    """Binary signature plus the offset from the function start to that signature."""

    offset: int
    bytes: bytes


_SIGNATURES: dict[str, tuple[AddressSignature, ...]] = {
    "read_file": (
        AddressSignature(
            16,
            bytes.fromhex("63602091f35301a9f30308aaf40301aaf55b02a9f50300aa"),
        ),
    ),
    "create_file": (
        AddressSignature(
            0,
            bytes.fromhex("e90300aa060080d2fd7bbca9000080d2"),
        ),
    ),
    "open_file": (
        AddressSignature(
            0,
            bytes.fromhex("04018052bff6ff170000000000000000"),
        ),
    ),
    "set_file_size": (
        AddressSignature(
            0,
            bytes.fromhex("fd7bbda9fd030091e80300aae30301aa"),
        ),
    ),
    "write_file": (
        AddressSignature(
            0,
            bytes.fromhex("fd7bbaa9fd030091e80300aaf35301a9"),
        ),
    ),
    # Alternate signature for a helper whose prologue varies across builds.
    "close_handle": (
        AddressSignature(
            8,
            bytes.fromhex("fd03009121d84eb9f35301a9f30300aa"),
        ),
        AddressSignature(
            8,
            bytes.fromhex("fd03009121184fb9f35301a9f30300aa"),
        ),
        AddressSignature(
            8,
            bytes.fromhex("fd03009121384fb9f35301a9f30300aa"),
        ),
    ),
    "malloc": (
        AddressSignature(
            0,
            bytes.fromhex("fd7bbea9fd030091e00f00f91f7c00f1"),
        ),
    ),
    "free": (
        AddressSignature(
            0,
            bytes.fromhex("fd7bbea9fd030091e00f00f93d620094"),
        ),
    ),
    "memcpy": (
        AddressSignature(
            0,
            bytes.fromhex("5f2403d52400028b0500028b5f0002f1"),
        ),
    ),
}

_CORE_SIGNATURE_NAMES = ("read_file", "malloc", "free", "memcpy")
_DEBUG_SIGNATURE_NAMES = (
    "create_file",
    "open_file",
    "set_file_size",
    "write_file",
    "close_handle",
)

# ============================================================================
# BSS Table Storage  (24 bytes in three 8-byte slots near BSS end)
#
#   lock  [+0]  recursion guard  (0 = free, 1 = loading)
#   retry [+4]  bad-table counter (stops repeated invalid-table parsing)
#   init  [+8]  "DBITRANS" magic sentinel — set once table is loaded
#   ptr   [+16] pointer to malloc'd table data
# ============================================================================

BSS_TABLE_MARGIN = 40
MAX_RETRIES = 30
FS_CONTEXT_SD_HANDLE_OFFSET = 0x68
EXPECTED_HOOK_INSTR = 0xA8C37BFD  # ldp x29, x30, [sp], #0x30
EXPECTED_LOADER_READY_INSTR = 0xF9403660  # ldr x0, [x19, #0x68]

_DBG_MESSAGES: dict[str, str] = {
    "hook":      "[dbitr] hook",
    "lookup":    "[dbitr] lookup ",
    "not_init":  "[dbitr] not_init",
    "load_ok":   "[dbitr] load_ok",
    "load_fail": "[dbitr] load_fail",
    "bad_table": "[dbitr] bad_table",
    "match":     "[dbitr] match",
    "miss":      "[dbitr] miss",
}


def _compute_bss_table_addrs(sections: NroSections) -> tuple[int, int, int, int]:
    """Return (lock, retry, init, ptr) BSS addresses for table storage."""
    bss_end = sections.data_offset + sections.data_size + sections.bss_size
    base = (bss_end - BSS_TABLE_MARGIN) & ~7
    return base, base + 4, base + 8, base + 16


def _read_u32(data: bytes, offset: int) -> int:
    """Read one little-endian AArch64 instruction word."""
    return int.from_bytes(data[offset : offset + 4], "little")


def _find_unique_signature(data: bytes, name: str) -> int:
    """Find one signature and return its function base address."""
    hits = _find_signature_hits(data, name)
    if len(hits) != 1:
        detail = "not found" if not hits else f"ambiguous: {', '.join(hex(h) for h in hits)}"
        raise DataError(f"Could not auto-detect DBI address for {name}: {detail}")
    return hits[0]


def _find_signature_hits(data: bytes, name: str) -> list[int]:
    """Find all function-base hits for one named signature group."""
    hits: list[int] = []
    for signature in _SIGNATURES[name]:
        pos = 0
        while True:
            hit = data.find(signature.bytes, pos)
            if hit < 0:
                break
            hits.append(hit - signature.offset)
            pos = hit + 1
    return sorted(set(hits))


def _find_get_fs_context(data: bytes) -> int:
    """Locate ``get_fs_context`` by selecting the most-referenced ``adrp; add; ret`` thunk."""
    ret_word = 0xD65F03C0  # ret
    candidates: list[int] = []
    for off in range(8, len(data) - 4, 4):
        if int.from_bytes(data[off : off + 4], "little") != ret_word:
            continue
        add_word = int.from_bytes(data[off - 4 : off], "little")
        adrp_word = int.from_bytes(data[off - 8 : off - 4], "little")
        # add (immediate, 64-bit), Rd=Rn=x0, sh free, op=0, S=0
        if add_word & 0xFFC003FF != 0x91000000:
            continue
        # adrp, Rd=x0
        if adrp_word & 0x9F00001F != 0x90000000:
            continue
        candidates.append(off - 8)

    bl_callers: dict[int, int] = {addr: 0 for addr in candidates}
    candidate_set = set(candidates)
    for off in range(0, len(data) - 4, 4):
        word = int.from_bytes(data[off : off + 4], "little")
        if word >> 26 != 0b100101:
            continue
        imm = word & 0x3FFFFFF
        if imm & (1 << 25):
            imm -= 1 << 26
        target = off + (imm << 2)
        if target in candidate_set:
            bl_callers[target] += 1

    best_addr = max(bl_callers, key=lambda k: bl_callers[k])
    best_count = bl_callers[best_addr]
    if best_count < 50:
        raise DataError(
            "Could not auto-detect DBI get_fs_context: top adrp+add+ret thunk "
            f"at 0x{best_addr:x} only has {best_count} BL callers (expected 500+); "
            "this DBI build does not match the expected layout."
        )
    return best_addr


def _find_string_hook(data: bytes) -> int:
    """Find the common std::string build helper return patched by the hot hook."""
    hook_signature = bytes.fromhex(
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
    pos = 0
    while True:
        hit = data.find(hook_signature, pos)
        if hit < 0:
            break
        hits.append(hit + 0x44)
        pos = hit + 4

    hits = sorted(set(hits))
    if len(hits) != 1:
        detail = "not found" if not hits else f"ambiguous: {', '.join(hex(h) for h in hits)}"
        raise DataError(f"Could not auto-detect DBI string hook: {detail}")
    return hits[0]


def _find_loader_hook(data: bytes) -> int:
    """Find a stable SD-ready hook site in the debug-flag-file-checker function.

    Identifies the function that dispatches on command types for checking SD
    debug flag files (dbi.force.debug, etc.) by searching for its dispatch
    sequence: ``cmp x0, #5`` / ``b.eq`` / ``cmp x0, #9``.

    The hook site is the first instruction after DBI's own readiness helper
    has returned success.  Loading before that helper is too early on some
    launchers, where ``sdmc:`` opens fail until this path finishes setup.
    """
    CMP5 = bytes([0x1F, 0x14, 0x00, 0xF1])  # cmp x0, #5
    CMP9 = bytes([0x1F, 0x24, 0x00, 0xF1])  # cmp x0, #9
    HOOK_OFFSET = 0x04  # hook site is the ldr immediately before cmp #5
    CBNZ_W0_MASK = 0xFF00001F
    CBNZ_W0 = 0x35000000

    hits: list[int] = []
    for off in range(HOOK_OFFSET, len(data) - 12, 4):
        if data[off : off + 4] != CMP5:
            continue
        # Next instruction must be a B.EQ (top byte 0x54, condition EQ = 0b0000)
        if data[off + 7] != 0x54 or (data[off + 4] & 0x0F) != 0:
            continue
        if data[off + 8 : off + 12] != CMP9:
            continue
        hook_site = off - HOOK_OFFSET
        if _read_u32(data, hook_site) != EXPECTED_LOADER_READY_INSTR:
            continue
        if _read_u32(data, hook_site - 4) & CBNZ_W0_MASK != CBNZ_W0:
            continue
        hits.append(hook_site)
        if len(hits) > 1:
            break

    if len(hits) != 1:
        detail = "not found" if not hits else f"ambiguous: {', '.join(hex(h) for h in hits)}"
        raise DataError(f"Could not auto-detect DBI loader hook: {detail}")
    return hits[0]


def discover_dbi_addresses(data: bytes, debug_mode: DebugMode = DebugMode.NONE) -> DbiPatchAddresses:
    """Auto-detect DBI helper and patch addresses used by the runtime hook."""
    debug_file = debug_mode.writes_file()
    names = _CORE_SIGNATURE_NAMES
    names += _DEBUG_SIGNATURE_NAMES if debug_file else ()
    resolved = {name: _find_unique_signature(data, name) for name in names}
    hook = _find_string_hook(data)
    loader_hook = _find_loader_hook(data)
    debug_file_addresses = (
        DebugFileAddresses(
            get_fs_context=_find_get_fs_context(data),
            create_file=resolved["create_file"],
            open_file=resolved["open_file"],
            set_file_size=resolved["set_file_size"],
            write_file=resolved["write_file"],
            close_handle=resolved["close_handle"],
        )
        if debug_file
        else None
    )
    return DbiPatchAddresses(
        read_file=resolved["read_file"],
        malloc=resolved["malloc"],
        free=resolved["free"],
        memcpy=resolved["memcpy"],
        hook=hook,
        hook_resume=hook + 4,
        loader_hook=loader_hook,
        loader_resume=loader_hook + 4,
        debug_file=debug_file_addresses,
    )


# ============================================================================
# Translation File Config
# ============================================================================

TRANS_PATH = "sdmc:/switch/DBI/translation.bin"
TRANS_PATH_LEN = len(TRANS_PATH)
DUMP_PATH = "sdmc:/switch/DBI/missing_translations.csv"
DUMP_PATH_LEN = len(DUMP_PATH)
DUMP_PATH_NOSDMC = DUMP_PATH[5:]
DUMP_MAX_FILE_SIZE = 0x100000

TABLE_VERSION = 2
TABLE_HEADER_SIZE = 0x20

# Entry layout (entry_size bytes):
#   [0-1]                 u16 source_len
#   [2-3]                 u16 target_len
#   [SOURCE_DATA_OFF ..]  UTF-8 source bytes (null-padded)
#   [target_data_off ..]  UTF-8 target bytes (null-padded)
SOURCE_DATA_OFF = 4


@dataclass(frozen=True)
class DebugAsm:
    """Optional debug trace snippets injected into generated assembly."""

    hook: str = ""
    lookup: str = ""
    not_init: str = ""    # table not yet loaded when lookup was called
    load_ok: str = ""
    load_fail: str = ""
    bad_table: str = ""
    match: str = ""
    miss: str = ""

# ============================================================================
# devkitA64 Paths
# ============================================================================

DEVKITPRO = Path("/opt/devkitpro")
DEVKIT_AS = DEVKITPRO / "devkitA64/bin/aarch64-none-elf-as"
DEVKIT_LD = DEVKITPRO / "devkitA64/bin/aarch64-none-elf-ld"
DEVKIT_OBJCOPY = DEVKITPRO / "devkitA64/bin/aarch64-none-elf-objcopy"
DEVKIT_OBJDUMP = DEVKITPRO / "devkitA64/bin/aarch64-none-elf-objdump"

# ============================================================================
# Assembly source
# ============================================================================


def _dbg_svc(label: str, size: int) -> str:
    """Emit OutputDebugString(label, size) for debug-only assembly."""
    return f"""\
    adrp    x0, {label}
    add     x0, x0, #:lo12:{label}
    mov     x1, #{size}
    svc     #0x27
"""


def _dbg_lookup_combined() -> str:
    """Emit '[dbitr] lookup <runtime-string>\\n' as a single svc call.

    Builds the message in a 96-byte stack buffer: 16-byte static prefix from
    .Ldbg_lookup, then up to 64 bytes of the runtime string (x22/x23), then
    a trailing newline.  Uses x9-x14 as scratch (all free at call site).
    SP is decremented by 96 (16-byte aligned) and restored before returning.
    """
    pfx = len(_DBG_MESSAGES["lookup"])  # 16
    return f"""\
    sub     sp, sp, #96
    adrp    x9, .Ldbg_lookup
    add     x9, x9, #:lo12:.Ldbg_lookup
    ldp     x10, x11, [x9]
    stp     x10, x11, [sp]
    mov     x10, #64
    cmp     x23, x10
    csel    x10, x23, x10, lo
    mov     x11, x10
    add     x12, sp, #{pfx}
    mov     x13, x22
    cbz     x10, .Llookup_dbg_end
.Llookup_dbg_copy:
    ldrb    w14, [x13], #1
    strb    w14, [x12], #1
    subs    x10, x10, #1
    b.ne    .Llookup_dbg_copy
.Llookup_dbg_end:
    mov     w14, #0x0a
    strb    w14, [x12]
    add     x1, x11, #{pfx + 1}
    mov     x0, sp
    svc     #0x27
    add     sp, sp, #96
"""


def _debug_trace_data() -> str:
    """Static string literals used by OutputDebugString in debug modes."""
    return "".join(
        f'.Ldbg_{name}:\n    .ascii  "{text.encode("unicode_escape").decode("ascii")}"\n'
        for name, text in _DBG_MESSAGES.items()
    )


def _debug_asm(enabled: bool) -> DebugAsm:
    """Build all optional debug trace snippets for one hook assembly."""
    if not enabled:
        return DebugAsm()
    snippets = {name: _dbg_svc(f".Ldbg_{name}", len(text)) for name, text in _DBG_MESSAGES.items()}
    snippets["lookup"] = _dbg_lookup_combined()
    return DebugAsm(**snippets)


def _format_debug_dump_block(template: str) -> str:
    """Fill constants in the debug-only CSV dump assembly template."""
    return (
        template.replace("{DUMP_PATH_LEN}", str(DUMP_PATH_LEN))
        .replace("{DUMP_MAX_FILE_SHIFT}", f"0x{DUMP_MAX_FILE_SIZE >> 16:x}")
        .replace("{FS_CONTEXT_SD_HANDLE_OFFSET}", f"0x{FS_CONTEXT_SD_HANDLE_OFFSET:x}")
    )


def _debug_dump_missing_asm(enabled: bool) -> str:
    """Debug-only assembly that appends one real table miss to the CSV dump."""
    if not enabled:
        return ""
    return _format_debug_dump_block(
        """
.Ldump_missing:
    /* Debug collection path:
     *   missing_translations.csv := old_file + '"' + utf8 + '",""' + '\\n'
     *
     * The table lock doubles as a re-entry guard for file I/O so any string
     * conversion triggered by read/write doesn't recurse back into us.
     */
    adrp    x9, table_lock_bss
    ldr     w10, [x9, #:lo12:table_lock_bss]
    cbnz    w10, .Lret_miss
    mov     w10, #1
    str     w10, [x9, #:lo12:table_lock_bss]

    sub     sp, sp, #0x40            /* old std::string + file handle scratch */
    add     x9, sp, #0x10            /* initialize old std::string as empty SSO */
    str     x9, [sp]
    str     xzr, [sp, #0x8]
    strb    wzr, [sp, #0x10]

    /* read_file_to_string(out=x8, len=x0, ptr=x1) */
    mov     x8, sp
    mov     x0, #{DUMP_PATH_LEN}
    adrp    x1, .Ldump_path
    add     x1, x1, #:lo12:.Ldump_path
    bl      read_file_to_string

    ldr     x20, [sp, #0x8]          /* x20 = old_len */
    ldr     x21, [sp]                /* x21 = old_data */

    /* Skip if this UTF-8 text already exists as a CSV first column (shape: '"' + text + '",') */
    cbz     x23, .Ldump_free_old
    add     x16, x23, #3
    cmp     x20, x16
    b.lo    .Ldump_unique
    sub     x9, x20, x16
    add     x9, x9, #1               /* candidate start count */
    mov     x10, x21                 /* candidate old_data ptr */
.Ldup_outer:
    ldrb    w14, [x10]
    cmp     w14, #0x22               /* '"' */
    b.ne    .Ldup_next
    add     x11, x10, #1
    mov     x12, x22
    mov     x13, x23
.Ldup_inner:
    cbz     x13, .Ldup_check_tail
    ldrb    w14, [x11], #1
    ldrb    w15, [x12], #1
    cmp     w14, w15
    b.ne    .Ldup_next
    sub     x13, x13, #1
    b       .Ldup_inner
.Ldup_check_tail:
    ldrb    w14, [x11], #1
    cmp     w14, #0x22               /* '"' */
    b.ne    .Ldup_next
    ldrb    w14, [x11]
    cmp     w14, #0x2c               /* ',' */
    b.eq    .Ldump_free_old          /* exact first-column match */
.Ldup_next:
    add     x10, x10, #1
    sub     x9, x9, #1
    cbnz    x9, .Ldup_outer

.Ldump_unique:
    movz    x9, #{DUMP_MAX_FILE_SHIFT}, lsl #16
    cmp     x20, x9
    b.hi    .Ldump_free_old          /* cap runaway duplicate dumps */

    add     x25, x20, x23
    add     x25, x25, #6             /* quote + utf8 + quote,quote,quote,newline */
    mov     x0, x25
    bl      malloc_func
    cbz     x0, .Ldump_free_old
    mov     x24, x0                  /* x24 = new file buffer */

    /* Copy existing file contents. */
    mov     x0, x24
    mov     x1, x21
    mov     x2, x20
    bl      memcpy_func

    /* Append CSV row: "original","" */
    add     x27, x24, x20
    mov     w9, #0x22                /* '"' */
    strb    w9, [x27], #1

    mov     x0, x27
    mov     x1, x22                  /* current UTF-8 string bytes */
    mov     x2, x23
    bl      memcpy_func

    add     x27, x27, x23
    mov     w9, #0x22                /* '"' */
    strb    w9, [x27], #1
    mov     w9, #0x2c                /* ',' */
    strb    w9, [x27], #1
    mov     w9, #0x22                /* '"' */
    strb    w9, [x27], #1
    strb    w9, [x27], #1
    mov     w9, #0x0a                /* '\\n' */
    strb    w9, [x27]

    /* Open + resize + write the whole CSV file. */
    bl      get_fs_context_func
    add     x0, x0, #{FS_CONTEXT_SD_HANDLE_OFFSET}  /* DBI sd filesystem handle */
    adrp    x1, .Ldump_path_nosdmc
    add     x1, x1, #:lo12:.Ldump_path_nosdmc
    mov     w2, #2                   /* OpenMode_Write */
    add     x3, sp, #0x20            /* nn::fs::FileHandle */
    bl      open_file_func
    cbnz    w0, .Ldump_create_and_open

.Ldump_write_opened:
    add     x0, sp, #0x20
    mov     x1, x25
    bl      set_file_size_func

    add     x0, sp, #0x20
    mov     x1, xzr                  /* offset */
    mov     x2, x24                  /* data */
    mov     x3, x25                  /* size */
    mov     w4, wzr                  /* WriteOption_None */
    bl      write_file_func

    add     x0, sp, #0x20
    bl      close_handle_func

.Ldump_free_new:
    mov     x0, x24
    bl      free_func

.Ldump_free_old:
    ldr     x0, [sp]
    add     x9, sp, #0x10
    cmp     x0, x9
    b.eq    .Ldump_done
    bl      free_func

.Ldump_done:
    add     sp, sp, #0x40
    adrp    x9, table_lock_bss
    str     wzr, [x9, #:lo12:table_lock_bss]
    b       .Lret_miss

.Ldump_create_and_open:
    bl      get_fs_context_func
    add     x0, x0, #{FS_CONTEXT_SD_HANDLE_OFFSET}
    adrp    x1, .Ldump_path_nosdmc
    add     x1, x1, #:lo12:.Ldump_path_nosdmc
    mov     x2, xzr                  /* initial size = 0 */
    mov     x3, xzr                  /* default create option */
    bl      create_file_func

    bl      get_fs_context_func
    add     x0, x0, #{FS_CONTEXT_SD_HANDLE_OFFSET}
    adrp    x1, .Ldump_path_nosdmc
    add     x1, x1, #:lo12:.Ldump_path_nosdmc
    mov     w2, #2                   /* OpenMode_Write */
    add     x3, sp, #0x20
    bl      open_file_func
    cbnz    w0, .Ldump_free_new
    b       .Ldump_write_opened
"""
    )


def _debug_dump_data_asm(enabled: bool) -> str:
    """Debug-only static path strings for the missing-translation CSV."""
    if not enabled:
        return ""
    return f""".Ldump_path:
    .ascii  "{DUMP_PATH}"
    .byte   0
.Ldump_path_nosdmc:
    .ascii  "{DUMP_PATH_NOSDMC}"
    .byte   0
"""


def _debug_miss_filter_asm(enabled: bool) -> str:
    """Debug-only filter that suppresses obvious non-source misses."""
    if not enabled:
        return ""
    return """
.Ldebug_miss_filter:
    /*
     * File-debug output is for untranslated source strings only. This hook can
     * see DBI strings after they were already translated and then padded or
     * formatted by settings/menu code. Suppress those by matching the current
     * text against the translation column before appending it.
     */
    cbz     x23, .Lret_miss

.Lscan_translation_outputs:
    ldr     w25, [x21, #0x0C]          /* entry_count */
    ldr     w26, [x21, #0x10]          /* entry_size */
    ldr     w28, [x21, #0x18]          /* tr_data_off */
    add     x24, x21, #0x20            /* first entry */
    cbz     w25, .Ldump_missing

.Ltr_scan:
    ldrh    w0, [x24, #0x2]            /* tr_len */
    cbz     w0, .Ltr_next
    cmp     x23, x0
    b.lo    .Ltr_next

    add     x1, x24, x28               /* translation bytes */
    mov     x2, x22                    /* current string */
    mov     w3, w0
.Ltr_cmp:
    cbz     w3, .Ltr_prefix_match
    ldrb    w4, [x1], #1
    ldrb    w5, [x2], #1
    cmp     w4, w5
    b.ne    .Ltr_next
    sub     w3, w3, #1
    b       .Ltr_cmp

.Ltr_prefix_match:
    cmp     x23, x0
    b.eq    .Lret_miss                 /* exact translation output */

    /*
     * Allow DBI's formatting suffix after an already-translated label:
     * spaces, colon, numeric values, paths, enum names, etc. If the suffix
     * contains more UTF-8 text, keep it for review.
     */
    add     x9, x22, x0
    sub     x10, x23, x0
.Ltr_suffix_ascii:
    cbz     x10, .Lret_miss
    ldrb    w11, [x9], #1
    cmp     w11, #0x80
    b.hs    .Ltr_next
    sub     x10, x10, #1
    b       .Ltr_suffix_ascii

.Ltr_next:
    add     x24, x24, x26
    sub     w25, w25, #1
    cbnz    w25, .Ltr_scan
    b       .Ldump_missing
"""


def _load_table_asm(debug: DebugAsm) -> str:
    """Assembly helper that loads and validates translation.bin outside the hot lookup path."""
    return f"""\
/* ──────────────────────────────────────────────────────────────────────────
 * _load_table_once()
 *
 * Called from the SD-ready loader hook. Owns file I/O and table publishing.
 * The hot string hook only checks table_init_bss and scans the loaded table.
 * ────────────────────────────────────────────────────────────────────── */
.global _load_table_once
_load_table_once:
    stp     x29, x30, [sp, #-0x60]!
    mov     x29, sp
    stp     x19, x20, [sp, #0x10]
    stp     x21, x22, [sp, #0x20]
    stp     x23, x24, [sp, #0x30]

    /* Build runtime "DBITRANS" sentinel. */
    movz    x20, #0x4244
    movk    x20, #0x5449, lsl #16
    movk    x20, #0x4152, lsl #32
    movk    x20, #0x534E, lsl #48

    /* Already loaded? */
    adrp    x9, table_init_bss
    ldr     x10, [x9, #:lo12:table_init_bss]
    cmp     x10, x20
    b.eq    .Lloader_ret

    /* First-load path: skip while guarded or after too many failures. */
    adrp    x9, table_lock_bss
    ldr     w10, [x9, #:lo12:table_lock_bss]
    cbnz    w10, .Lloader_ret
    ldr     w10, [x9, #:lo12:table_retry_bss]
    cmp     w10, #{MAX_RETRIES}
    b.ge    .Lloader_ret

    /* Set recursion guard before any file I/O. */
    mov     w10, #1
    str     w10, [x9, #:lo12:table_lock_bss]

    /* Read translation.bin into a temporary string buffer. */
    sub     sp, sp, #0x20
    add     x9, sp, #0x10
    str     x9, [sp]
    str     xzr, [sp, #0x8]
    strb    wzr, [sp, #0x10]
    mov     x8, sp
    mov     x0, #{TRANS_PATH_LEN}
    adrp    x1, .Ltrans_path
    add     x1, x1, #:lo12:.Ltrans_path
    bl      read_file_to_string

    /* Reject empty or truncated table files before allocating storage. */
    ldr     x24, [sp, #0x8]             /* file size */
    cmp     x24, #{TABLE_HEADER_SIZE}
    b.lt    .Lloader_load_fail_free

    /* Copy the file into persistent storage owned by the translation hook. */
    mov     x0, x24
    bl      malloc_func
    cbz     x0, .Lloader_load_fail_free

    mov     x21, x0                     /* persistent table buffer */
    ldr     x1, [sp]
    mov     x2, x24
    bl      memcpy_func

    /* Free the temporary string heap storage when the buffer is not SSO. */
    ldr     x0, [sp]
    add     x9, sp, #0x10
    cmp     x0, x9
    b.eq    .Lloader_skip_str_free
    bl      free_func
.Lloader_skip_str_free:
    add     sp, sp, #0x20

    /* Validate the loaded table before publishing it. */
    ldr     x10, [x21]
    movz    x11, #0x4244
    movk    x11, #0x5449, lsl #16
    movk    x11, #0x4E52, lsl #32
    movk    x11, #0x0053, lsl #48
    cmp     x10, x11
    b.ne    .Lloader_bad_table

    ldr     w10, [x21, #0x8]            /* version */
    cmp     w10, #{TABLE_VERSION}
    b.ne    .Lloader_bad_table

    ldr     w10, [x21, #0x0C]           /* entry_count */
    ldr     w11, [x21, #0x10]           /* entry_size */
    ldr     w12, [x21, #0x14]           /* source_data_off */
    ldr     w13, [x21, #0x18]           /* tr_data_off */
    cbz     w10, .Lloader_bad_table
    cmp     w11, #{SOURCE_DATA_OFF}
    b.lo    .Lloader_bad_table
    cmp     w12, #{SOURCE_DATA_OFF}
    b.ne    .Lloader_bad_table
    cmp     w13, w12
    b.lo    .Lloader_bad_table
    cmp     w11, w13
    b.lo    .Lloader_bad_table
    umull   x14, w10, w11
    add     x14, x14, #{TABLE_HEADER_SIZE}
    cmp     x24, x14
    b.ne    .Lloader_bad_table

    /* Publish the table only after validation succeeds. */
    adrp    x9, table_ptr_bss
    str     x21, [x9, #:lo12:table_ptr_bss]
    adrp    x9, table_init_bss
    str     x20, [x9, #:lo12:table_init_bss]
    adrp    x9, table_lock_bss
    str     wzr, [x9, #:lo12:table_lock_bss]

{debug.load_ok}\
    b       .Lloader_ret

.Lloader_load_fail_free:
    /* File read failed or returned too little data; release temporary storage. */
    ldr     x0, [sp]
    add     x9, sp, #0x10
    cmp     x0, x9
    b.eq    .Lloader_load_fail
    bl      free_func
.Lloader_load_fail:
    add     sp, sp, #0x20
{debug.load_fail}\
    /* File missing or FS not ready yet: clear lock without counting failure.
     * Do NOT increment table_retry_bss: this failure is transient (SD not
     * mounted yet, or file not yet copied to the card).  If DBI reaches this
     * loader path again, the read may succeed.  The retry counter is reserved
     * for the permanent-error path (.Lloader_bad_table). */
    adrp    x9, table_lock_bss
    str     wzr, [x9, #:lo12:table_lock_bss]
    b       .Lloader_ret

.Lloader_bad_table:
    /* The persistent copy is invalid and must not be published. */
{debug.bad_table}\
    mov     x0, x21
    bl      free_func

.Lloader_note_failure:
    /* Count failure and clear recursion guard so future calls can continue. */
    adrp    x9, table_lock_bss
    ldr     w10, [x9, #:lo12:table_retry_bss]
    add     w10, w10, #1
    str     w10, [x9, #:lo12:table_retry_bss]
    str     wzr, [x9, #:lo12:table_lock_bss]

.Lloader_ret:
    ldp     x23, x24, [sp, #0x30]
    ldp     x21, x22, [sp, #0x20]
    ldp     x19, x20, [sp, #0x10]
    ldp     x29, x30, [sp], #0x60
    ret
"""


def generate_asm(addresses: DbiPatchAddresses, debug_mode: DebugMode = DebugMode.NONE) -> str:
    """Generate the ARM64 loader and returned-string hooks.

    Strategy
    --------
    We patch the common std::string builder after it copies the source bytes
    and records the resulting length:

    Patch site replaces:
        ldp x29, x30, [sp], #0x30

    with:
        bl _post_hook

    On match, the hook overwrites the returned std::string in-place when the
    translation fits the current SSO/heap capacity. Longer translations allocate
    a new heap buffer and update the std::string fields.

    Translation lookup is exact: current UTF-8 byte length must match source_len,
    then bytes must compare equal. Normal misses return without side effects.
    Debug misses are appended to missing_translations.csv only after a table
    has loaded and scan completed; load failures are not treated as misses.

    Note: x18 is the TLS register on Horizon OS, so the hook never uses it.
    """
    debug_file = debug_mode.writes_file()
    debug_console = debug_mode.writes_console()
    miss_branch = "b       .Ldebug_miss_filter" if debug_file else "b       .Lret_miss"
    debug = _debug_asm(debug_console)
    dump_block = _debug_dump_missing_asm(debug_file)
    dump_data = _debug_dump_data_asm(debug_file)
    debug_miss_filter = _debug_miss_filter_asm(debug_file)
    debug_miss_trace = "" if debug_file else debug.miss
    load_table = _load_table_asm(debug)
    return f"""\
/*
 * DBI NRO Translation Hook
 *
 * POST-HOOK for the common std::string build helper
 * Patch site:     0x{addresses.hook:08x}
 * Resume address: 0x{addresses.hook_resume:08x}
 * Output register: x3
 *
 * SD-ready loader hook
 * Patch site:     0x{addresses.loader_hook:08x}
 * Resume address: 0x{addresses.loader_resume:08x}
 * Replaced insn:  ldr x0, [x19, #0x68]
 */

.section .text

/*
 * Both patch sites BL here. Dispatch by LR so one entry handles both hooks.
 */
.global _entry_hook
_entry_hook:
    adrp    x16, loader_resume
    add     x16, x16, #:lo12:loader_resume
    cmp     x30, x16
    b.eq    _loader_hook
    b       _post_hook

_loader_hook:
    sub     sp, sp, #0x60
    stp     x0, x1, [sp, #0x00]
    stp     x2, x3, [sp, #0x10]
    stp     x4, x5, [sp, #0x20]
    stp     x6, x7, [sp, #0x30]
    str     x8, [sp, #0x40]
    str     x30, [sp, #0x48]

    bl      _load_table_once

    ldr     x30, [sp, #0x48]
    ldr     x8, [sp, #0x40]
    ldp     x6, x7, [sp, #0x30]
    ldp     x4, x5, [sp, #0x20]
    ldp     x2, x3, [sp, #0x10]
    ldp     x0, x1, [sp, #0x00]
    add     sp, sp, #0x60

    ldr     x0, [x19, #0x68]           /* replay displaced loader instruction */
    b       loader_resume

_post_hook:
    /* x3 = output std::string*, x30 = return to patch site + 4 */
    stp     x29, x30, [sp, #-0x80]!
    mov     x29, sp
    stp     x19, x20, [sp, #0x10]
    stp     x21, x22, [sp, #0x20]
    stp     x23, x24, [sp, #0x30]
    stp     x25, x26, [sp, #0x40]
    stp     x27, x28, [sp, #0x50]

    mov     x19, x3                     /* std::string* */

    ldr     x22, [x19]                  /* current data ptr */
    ldr     x23, [x19, #0x8]            /* current byte length */

{debug.hook}\
    mov     x0, x22
    mov     x1, x23
    bl      _shared_lookup
    cbz     x0, .Ldone_post

    mov     x24, x0                     /* translation ptr */
    mov     x25, x1                     /* translation len */

    /* Determine current std::string capacity. */
    add     x9, x19, #0x10              /* inline SSO buffer */
    cmp     x22, x9
    b.eq    .Lcap_sso
    ldr     x10, [x19, #0x10]           /* heap capacity */
    b       .Lcap_ready
.Lcap_sso:
    mov     x10, #15
.Lcap_ready:
    cmp     x25, x10
    b.hi    .Lreplace_alloc

    /* Fast path: translation fits current storage. */
    mov     x0, x22
    mov     x1, x24
    mov     x2, x25
    bl      memcpy_func

    str     x25, [x19, #0x8]
    strb    wzr, [x22, x25]
    b       .Ldone_post

.Lreplace_alloc:
    /* Slow path: grow std::string storage for longer translations. */
    add     x0, x25, #1                 /* include NUL terminator */
    bl      malloc_func
    cbz     x0, .Ldone_post             /* allocation failed: leave original */
    mov     x26, x0                     /* new data ptr */

    mov     x0, x26
    mov     x1, x24
    mov     x2, x25
    bl      memcpy_func
    strb    wzr, [x26, x25]

    add     x27, x19, #0x10             /* old SSO inline buffer */
    cmp     x22, x27
    b.eq    .Linstall_alloc
    mov     x0, x22                     /* free old heap buffer */
    bl      free_func

.Linstall_alloc:
    str     x26, [x19]                  /* data */
    str     x25, [x19, #0x8]            /* length */
    str     x25, [x19, #0x10]           /* heap capacity */

.Ldone_post:
    mov     x0, x19                     /* preserve original function return value */
    ldp     x27, x28, [sp, #0x50]
    ldp     x25, x26, [sp, #0x40]
    ldp     x23, x24, [sp, #0x30]
    ldp     x21, x22, [sp, #0x20]
    ldp     x19, x20, [sp, #0x10]
    ldp     x29, x30, [sp], #0x80

    /* Replay the common string builder's displaced return instruction. */
    ldp     x29, x30, [sp], #0x30
    b       hook_resume

{load_table}

/* ──────────────────────────────────────────────────────────────────────────
 * _shared_lookup(x0=utf8_ptr, x1=utf8_len) -> (x0=tr_ptr or 0, x1=tr_len)
 *
 * Hot path: checks that the loader hook has published a table, then
 * linear-scans entries for an exact match. Returns a pointer into the
 * persistent table buffer (no copies, no allocations on hit).
 *
 * The recursion guard table_lock_bss prevents file I/O from the loader hook
 * or debug CSV dump from re-entering string translation.
 * ────────────────────────────────────────────────────────────────────── */
.global _shared_lookup
_shared_lookup:
    stp     x29, x30, [sp, #-0x70]!
    mov     x29, sp
    stp     x19, x20, [sp, #0x10]
    stp     x21, x22, [sp, #0x20]
    stp     x23, x24, [sp, #0x30]
    stp     x25, x26, [sp, #0x40]
    stp     x27, x28, [sp, #0x50]

    mov     x22, x0                     /* preserve utf8_ptr */
    mov     x23, x1                     /* preserve utf8_len */

{debug.lookup}\
    /* File I/O can trigger string conversion; never translate or dump recursively. */
    adrp    x9, table_lock_bss
    ldr     w10, [x9, #:lo12:table_lock_bss]
    cbnz    w10, .Lret_miss

    /* Build "DBITRANS" runtime sentinel and require the loader hook to publish it. */
    movz    x20, #0x4244
    movk    x20, #0x5449, lsl #16
    movk    x20, #0x4152, lsl #32
    movk    x20, #0x534E, lsl #48

    /* Already loaded? */
    adrp    x9, table_init_bss
    ldr     x21, [x9, #:lo12:table_init_bss]
    cmp     x21, x20
    b.ne    .Lret_not_init

    /* Table is available; scan fixed-width entries for an exact match. */
    adrp    x9, table_ptr_bss
    ldr     x21, [x9, #:lo12:table_ptr_bss]
    cbz     x21, .Lret_miss

    /* Read table header fields */
    ldr     w25, [x21, #0x0C]           /* entry_count */
    ldr     w26, [x21, #0x10]           /* entry_size  */
    ldr     w27, [x21, #0x14]           /* source_data_off */
    ldr     w28, [x21, #0x18]           /* tr_data_off */
    add     x24, x21, #0x20             /* first entry */
    sub     w6, w28, w27                /* max source bytes inside one entry */

    cbz     w25, .Lret_miss

.Lscan:
    ldrh    w0, [x24]                   /* source_len */
    cmp     w0, w6
    b.hi    .Lret_miss                  /* corrupt table entry */
    cmp     w23, w0
    b.ne    .Lnext_entry

    /* Byte-by-byte comparison: entry[source_data_off..] vs string data */
    add     x1, x24, x27                /* source bytes in entry */
    mov     x2, x22                     /* input ptr */
    mov     w3, w0
.Lcmp:
    cbz     w3, .Lmatch
    ldrb    w4, [x1], #1
    ldrb    w5, [x2], #1
    cmp     w4, w5
    b.ne    .Lnext_entry
    sub     w3, w3, #1
    b       .Lcmp

.Lmatch:
{debug.match}\
    ldrh    w1, [x24, #0x2]             /* tr_len */
    sub     w6, w26, w28                /* max translation bytes in one entry */
    cmp     w1, w6
    b.hi    .Lret_miss                  /* corrupt table entry */
    add     x0, x24, x28                /* tr_ptr (into persistent buffer) */
    b       .Lret

.Lnext_entry:
    add     x24, x24, x26            /* advance by entry_size */
    sub     w25, w25, #1
    cbnz    w25, .Lscan
{debug_miss_trace}\
    {miss_branch}
{debug_miss_filter}

{dump_block}

.Lret_not_init:
{debug.not_init}\
.Lret_miss:
    mov     x0, xzr
    mov     x1, xzr
.Lret:
    ldp     x27, x28, [sp, #0x50]
    ldp     x25, x26, [sp, #0x40]
    ldp     x23, x24, [sp, #0x30]
    ldp     x21, x22, [sp, #0x20]
    ldp     x19, x20, [sp, #0x10]
    ldp     x29, x30, [sp], #0x70
    ret


/* Embedded data */
.align 3
.Ltrans_path:
    .ascii  "{TRANS_PATH}"
    .byte   0
{_debug_trace_data() if debug_console else ""}
{dump_data}
"""


def generate_linker_script(
    hook_addr: int,
    bss_addrs: tuple[int, int, int, int],
    addresses: DbiPatchAddresses,
    debug_mode: DebugMode = DebugMode.NONE,
) -> str:
    """Generate linker script placing the hook code at the given address."""
    lock, retry, init, ptr = bss_addrs
    debug_symbols = ""
    if debug_mode.writes_file():
        debug_addresses = addresses.debug_file
        if debug_addresses is None:
            raise DataError("Debug file output requested but DBI filesystem helper addresses are missing")
        debug_symbols = f"""get_fs_context_func = 0x{debug_addresses.get_fs_context:x};
create_file_func    = 0x{debug_addresses.create_file:x};
open_file_func      = 0x{debug_addresses.open_file:x};
set_file_size_func  = 0x{debug_addresses.set_file_size:x};
write_file_func     = 0x{debug_addresses.write_file:x};
close_handle_func   = 0x{debug_addresses.close_handle:x};
"""
    return f"""\
/* NRO Translation Hook — Linker Script */
SECTIONS {{
    . = 0x{hook_addr:x};
    .text : {{ *(.text) }}
}}

/* DBI helper function addresses */
read_file_to_string = 0x{addresses.read_file:x};
{debug_symbols}\
malloc_func         = 0x{addresses.malloc:x};
free_func           = 0x{addresses.free:x};
memcpy_func         = 0x{addresses.memcpy:x};

/* Resume address after replaying the displaced instruction */
hook_resume         = 0x{addresses.hook_resume:x};
loader_resume       = 0x{addresses.loader_resume:x};

/* BSS storage: recursion guard, retry counter, magic sentinel, table pointer */
table_lock_bss  = 0x{lock:x};
table_retry_bss = 0x{retry:x};
table_init_bss  = 0x{init:x};
table_ptr_bss   = 0x{ptr:x};
"""


# ============================================================================
# Build pipeline
# ============================================================================


@dataclass(frozen=True)
class HookBuild:
    """Linked hook code."""

    code: bytes


@dataclass(frozen=True)
class PatchLayout:
    """Resolved binary layout and storage addresses for one NRO patch run."""

    sections: NroSections
    text_end: int
    data_start: int
    data_end: int
    bss_end: int
    bss_addrs: tuple[int, int, int, int]


def build_hook_code(
    hook_code_addr: int,
    bss_addrs: tuple[int, int, int, int],
    addresses: DbiPatchAddresses,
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
        ld_source = generate_linker_script(
            hook_code_addr,
            bss_addrs,
            addresses,
            debug_mode=debug_mode,
        )

        asm_file.write_text(asm_source)
        ld_file.write_text(ld_source)

        if verbose:
            log.debug(f"--- hook.S ---\n{asm_source}")
            log.debug(f"--- hook.ld ---\n{ld_source}")

        result = subprocess.run(
            [str(DEVKIT_AS), "-o", str(obj_file), str(asm_file)],
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            log.error(f"Assembly failed:\n{result.stderr}")
            raise RuntimeError("Assembly failed")

        result = subprocess.run(
            [str(DEVKIT_LD), "-T", str(ld_file), "-o", str(elf_file), str(obj_file)],
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            log.error(f"Link failed:\n{result.stderr}")
            raise RuntimeError("Link failed")

        result = subprocess.run(
            [str(DEVKIT_OBJCOPY), "-O", "binary", "-j", ".text", str(elf_file), str(bin_file)],
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            log.error(f"objcopy failed:\n{result.stderr}")
            raise RuntimeError("objcopy failed")

        if verbose:
            result = subprocess.run(
                [str(DEVKIT_OBJDUMP), "-d", str(elf_file)],
                capture_output=True,
                text=True,
            )
            log.debug(f"--- Disassembly ---\n{result.stdout}")

        return HookBuild(
            code=bin_file.read_bytes(),
        )


# ============================================================================
# NRO helpers
# ============================================================================


def find_text_free(data: bytes, text_end: int, min_size: int) -> int:
    """Find the start of zero-filled free space at the end of .text."""
    pos = text_end - 1
    while pos >= 0 and data[pos] == 0:
        pos -= 1
    start = (pos + 1 + 7) & ~7  # align to 8 bytes (required for ADRP)
    free = text_end - start
    if free < min_size:
        raise ValueError(f"Not enough .text free space: {free} < {min_size} bytes")
    return start


def encode_bl(pc: int, target: int) -> int:
    """Encode an ARM64 BL instruction."""
    off = (target - pc) >> 2
    if not (-(1 << 25) <= off < (1 << 25)):
        raise InvalidAddressError(off, "BL offset out of ±128 MB range")
    return 0x94000000 | (off & 0x3FFFFFF)


def _resolve_patch_layout(nro_path: Path) -> PatchLayout:
    """Parse section layout and derive BSS scratch slots."""
    sections = parse_nro_file(nro_path)
    if not sections:
        raise DataError("Failed to parse NRO header")

    text_end = sections.text_offset + sections.text_size
    data_start = sections.data_offset
    data_end = sections.data_offset + sections.data_size
    bss_end = data_end + sections.bss_size
    return PatchLayout(
        sections=sections,
        text_end=text_end,
        data_start=data_start,
        data_end=data_end,
        bss_end=bss_end,
        bss_addrs=_compute_bss_table_addrs(sections),
    )


def _log_patch_layout(layout: PatchLayout) -> None:
    """Log NRO section and BSS scratch-slot layout."""
    lock_addr, retry_addr, init_addr, ptr_addr = layout.bss_addrs
    log.step(f".text:   0x0-0x{layout.text_end:x}")
    log.step(
        f".rodata: 0x{layout.sections.ro_offset:x}-"
        f"0x{layout.sections.ro_offset + layout.sections.ro_size:x}"
    )
    log.step(f".data:   0x{layout.data_start:x}-0x{layout.data_end:x}")
    log.step(f"BSS:     0x{layout.data_end:x}-0x{layout.bss_end:x}")
    log.step(
        f"BSS table: lock=0x{lock_addr:x} retry=0x{retry_addr:x} "
        f"init=0x{init_addr:x} ptr=0x{ptr_addr:x}"
    )


def _log_dbi_addresses(addresses: DbiPatchAddresses, debug_mode: DebugMode) -> None:
    """Log resolved DBI helper addresses."""
    log.step(
        "DBI addresses: "
        f"hook=0x{addresses.hook:x}, loader=0x{addresses.loader_hook:x}, "
        f"read=0x{addresses.read_file:x}, debug={debug_mode.value}"
    )
    if not debug_mode.writes_file():
        return

    debug_addresses = addresses.debug_file
    if debug_addresses is None:
        raise DataError("Debug file output requested but DBI filesystem helper addresses are missing")
    log.step(
        f"Debug file helpers: open=0x{debug_addresses.open_file:x}, "
        f"write=0x{debug_addresses.write_file:x}"
    )


def _validate_patch_site(raw: bytes, patch_addr: int, expected_instr: int, name: str) -> None:
    """Verify that the auto-detected patch site still contains the expected instruction."""
    original_instr = struct.unpack_from("<I", raw, patch_addr)[0]
    log.step(f"{name} site 0x{patch_addr:x}: original instruction = 0x{original_instr:08x}")
    if original_instr != expected_instr:
        raise DataError(
            f"Unexpected {name} instruction at 0x{patch_addr:x}: "
            f"got 0x{original_instr:08x}, expected 0x{expected_instr:08x}"
        )


# ============================================================================
# NACP patching
# ============================================================================


def _patch_nacp_author(data: bytearray, author: str = "patched") -> str:
    """Patch the NACP author field in the NRO's ASET section.

    Returns the display version string read from NACP.
    """
    nro_file_size = struct.unpack_from("<I", data, 0x18)[0]
    if nro_file_size >= len(data) or data[nro_file_size : nro_file_size + 4] != b"ASET":
        return "unknown"

    aset_base = nro_file_size
    nacp_off = struct.unpack_from("<Q", data, aset_base + 0x18)[0]
    nacp_sz = struct.unpack_from("<Q", data, aset_base + 0x20)[0]
    if nacp_sz < 0x3000:
        return "unknown"

    nacp_abs = aset_base + nacp_off

    ver_off = nacp_abs + 0x3060
    nro_version = (
        bytes(data[ver_off : ver_off + 0x10]).split(b"\x00")[0].decode("utf-8", errors="replace")
    )

    author_bytes = author.encode("utf-8") + b"\x00"
    for i in range(16):
        author_off = nacp_abs + i * 0x300 + 0x200
        data[author_off : author_off + 0x100] = b"\x00" * 0x100
        data[author_off : author_off + len(author_bytes)] = author_bytes

    log.step(f'Patched NACP: version={nro_version}, author → "{author}" (all 16 language slots)')
    return nro_version

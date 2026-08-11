"""Debug-only assembly: trace markers and the missing-translation CSV dump."""

from __future__ import annotations

from dataclasses import dataclass

from .format import (
    DUMP_MAX_FILE_SIZE,
    DUMP_PATH,
    DUMP_PATH_LEN,
    DUMP_PATH_NOSDMC,
    ENTRY_TARGET_LENGTH_OFFSET,
    FS_CONTEXT_SD_HANDLE_OFFSET,
    TABLE_ENTRY_COUNT_OFFSET,
    TABLE_ENTRY_SIZE_OFFSET,
    TABLE_HEADER_SIZE,
    TABLE_TARGET_DATA_OFFSET_FIELD,
)

_DBG_MESSAGES: dict[str, str] = {
    "hook": "[dbitr] hook",
    "lookup": "[dbitr] lookup ",
    "not_init": "[dbitr] not_init",
    "load_ok": "[dbitr] load_ok",
    "load_fail": "[dbitr] load_fail",
    "bad_table": "[dbitr] bad_table",
    "match": "[dbitr] match",
    "miss": "[dbitr] miss",
}


@dataclass(frozen=True, slots=True)
class DebugAsm:
    """Optional debug trace snippets injected into generated assembly."""

    hook: str = ""
    lookup: str = ""
    not_init: str = ""
    load_ok: str = ""
    load_fail: str = ""
    bad_table: str = ""
    match: str = ""
    miss: str = ""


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


def build_debug_asm(enabled: bool) -> DebugAsm:
    """Build all optional debug trace snippets for one hook assembly."""
    if not enabled:
        return DebugAsm()
    snippets = {
        name: _dbg_svc(f".Ldbg_{name}", len(message)) for name, message in _DBG_MESSAGES.items()
    }
    snippets["lookup"] = _dbg_lookup_combined()
    return DebugAsm(**snippets)


def build_debug_trace_data(enabled: bool) -> str:
    return _debug_trace_data() if enabled else ""


def _format_debug_dump_block(template: str) -> str:
    """Fill constants in the debug-only CSV dump assembly template."""
    return (
        template.replace("{DUMP_PATH_LEN}", str(DUMP_PATH_LEN))
        .replace("{DUMP_MAX_FILE_SHIFT}", f"0x{DUMP_MAX_FILE_SIZE >> 16:x}")
        .replace("{FS_CONTEXT_SD_HANDLE_OFFSET}", f"0x{FS_CONTEXT_SD_HANDLE_OFFSET:x}")
    )


def build_missing_dump_asm(enabled: bool) -> str:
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


def build_dump_data_asm(enabled: bool) -> str:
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


def build_miss_filter_asm(enabled: bool) -> str:
    """Debug-only filter that suppresses obvious non-source misses."""
    if not enabled:
        return ""
    return f"""
.Ldebug_miss_filter:
    /*
     * File-debug output is for untranslated source strings only. This hook can
     * see DBI strings after they were already translated and then padded or
     * formatted by settings/menu code. Suppress those by matching the current
     * text against the translation column before appending it.
     */
    cbz     x23, .Lret_miss

.Lscan_translation_outputs:
    ldr     w25, [x21, #{TABLE_ENTRY_COUNT_OFFSET}]  /* entry_count */
    ldr     w26, [x21, #{TABLE_ENTRY_SIZE_OFFSET}]   /* entry_size */
    ldr     w28, [x21, #{TABLE_TARGET_DATA_OFFSET_FIELD}] /* tr_data_off */
    add     x24, x21, #{TABLE_HEADER_SIZE}           /* first entry */
    cbz     w25, .Ldump_missing

.Ltr_scan:
    ldrh    w0, [x24, #{ENTRY_TARGET_LENGTH_OFFSET}] /* tr_len */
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

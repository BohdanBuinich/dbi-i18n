"""Generate the AArch64 loader and returned-string hook assembly."""

from __future__ import annotations

from ..structures import DebugMode, PatchAddresses
from .debug import (
    build_debug_asm,
    build_debug_trace_data,
    build_dump_data_asm,
    build_miss_filter_asm,
    build_missing_dump_asm,
)
from .format import (
    ENTRY_SOURCE_LENGTH_OFFSET,
    ENTRY_TARGET_LENGTH_OFFSET,
    TABLE_ENTRY_COUNT_OFFSET,
    TABLE_ENTRY_SIZE_OFFSET,
    TABLE_HEADER_SIZE,
    TABLE_READY_SENTINEL,
    TABLE_SOURCE_DATA_OFFSET_FIELD,
    TABLE_TARGET_DATA_OFFSET_FIELD,
    TRANS_PATH,
    load_constant_64,
)
from .loader import build_load_table_asm
from .state_init import build_ensure_state_init_asm


def generate_asm(addresses: PatchAddresses, debug_mode: DebugMode = DebugMode.NONE) -> str:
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
    debug_file = debug_mode.writes_file
    debug_console = debug_mode.writes_console
    miss_branch = "b       .Ldebug_miss_filter" if debug_file else "b       .Lret_miss"
    debug = build_debug_asm(debug_console)
    dump_block = build_missing_dump_asm(debug_file)
    dump_data = build_dump_data_asm(debug_file)
    debug_miss_filter = build_miss_filter_asm(debug_file)
    debug_miss_trace = "" if debug_file else debug.miss
    load_table = build_load_table_asm(debug)
    state_init = build_ensure_state_init_asm()
    return f"""\
/*
 * DBI NRO Translation Hook
 *
 * POST-HOOK for the common std::string build helper
 * Patch site:     0x{addresses.string_hook:08x}
 * Resume address: 0x{addresses.string_resume:08x}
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

{state_init}

/*
 * _shared_lookup(x0=utf8_ptr, x1=utf8_len) -> (x0=tr_ptr or 0, x1=tr_len)
 *
 * Hot path: checks that the loader hook has published a table, then
 * linear-scans entries for an exact match. Returns a pointer into the
 * persistent table buffer (no copies, no allocations on hit).
 *
 * The recursion guard table_lock_bss prevents file I/O from the loader hook
 * or debug CSV dump from re-entering string translation.
 */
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

    /* Self-heal launcher-leftover lock/retry state before reading either. */
    bl      _ensure_state_init

{debug.lookup}\
    /* File I/O can trigger string conversion; never translate or dump recursively. */
    adrp    x9, table_lock_bss
    ldr     w10, [x9, #:lo12:table_lock_bss]
    cbnz    w10, .Lret_miss

    /* Require the loader hook to publish the runtime "DBITRANS" sentinel. */
{load_constant_64("x20", TABLE_READY_SENTINEL)}\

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
    ldr     w25, [x21, #{TABLE_ENTRY_COUNT_OFFSET}] /* entry_count */
    ldr     w26, [x21, #{TABLE_ENTRY_SIZE_OFFSET}]  /* entry_size */
    ldr     w27, [x21, #{TABLE_SOURCE_DATA_OFFSET_FIELD}] /* source_data_off */
    ldr     w28, [x21, #{TABLE_TARGET_DATA_OFFSET_FIELD}] /* tr_data_off */
    add     x24, x21, #{TABLE_HEADER_SIZE} /* first entry */
    sub     w6, w28, w27                /* max source bytes inside one entry */

    cbz     w25, .Lret_miss

.Lscan:
    ldrh    w0, [x24, #{ENTRY_SOURCE_LENGTH_OFFSET}] /* source_len */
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
    ldrh    w1, [x24, #{ENTRY_TARGET_LENGTH_OFFSET}] /* tr_len */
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
{build_debug_trace_data(debug_console)}
{dump_data}
"""

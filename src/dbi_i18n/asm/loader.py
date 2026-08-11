"""Assembly for ``_load_table_once``: reads and validates translation.bin."""

from __future__ import annotations

from .debug import DebugAsm
from .format import (
    ENTRY_SOURCE_DATA_OFFSET,
    MAX_RETRIES,
    TABLE_ENTRY_COUNT_OFFSET,
    TABLE_ENTRY_SIZE_OFFSET,
    TABLE_HEADER_SIZE,
    TABLE_MAGIC,
    TABLE_READY_SENTINEL,
    TABLE_SOURCE_DATA_OFFSET_FIELD,
    TABLE_TARGET_DATA_OFFSET_FIELD,
    TABLE_VERSION,
    TABLE_VERSION_OFFSET,
    TRANS_PATH_LEN,
    load_constant_64,
)


def build_load_table_asm(debug: DebugAsm) -> str:
    """Assembly helper that loads and validates translation.bin outside the hot lookup path."""
    return f"""\
/*
 * _load_table_once()
 *
 * Called from the SD-ready loader hook. Owns file I/O and table publishing.
 * The hot string hook only checks table_init_bss and scans the loaded table.
 */
.global _load_table_once
_load_table_once:
    stp     x29, x30, [sp, #-0x60]!
    mov     x29, sp
    stp     x19, x20, [sp, #0x10]
    stp     x21, x22, [sp, #0x20]
    stp     x23, x24, [sp, #0x30]

    /* Self-heal launcher-leftover lock/retry state before reading either. */
    bl      _ensure_state_init

    /* Build the runtime "DBITRANS" sentinel without embedding it as data. */
{load_constant_64("x20", TABLE_READY_SENTINEL)}\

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
{load_constant_64("x11", TABLE_MAGIC)}\
    cmp     x10, x11
    b.ne    .Lloader_bad_table

    ldr     w10, [x21, #{TABLE_VERSION_OFFSET}] /* version */
    cmp     w10, #{TABLE_VERSION}
    b.ne    .Lloader_bad_table

    ldr     w10, [x21, #{TABLE_ENTRY_COUNT_OFFSET}] /* entry_count */
    ldr     w11, [x21, #{TABLE_ENTRY_SIZE_OFFSET}]  /* entry_size */
    ldr     w12, [x21, #{TABLE_SOURCE_DATA_OFFSET_FIELD}] /* source_data_off */
    ldr     w13, [x21, #{TABLE_TARGET_DATA_OFFSET_FIELD}] /* tr_data_off */
    cbz     w10, .Lloader_bad_table
    cmp     w11, #{ENTRY_SOURCE_DATA_OFFSET}
    b.lo    .Lloader_bad_table
    cmp     w12, #{ENTRY_SOURCE_DATA_OFFSET}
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

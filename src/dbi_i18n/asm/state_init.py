"""Assembly for ``_ensure_state_init``: self-heals launcher-leftover BSS."""

from __future__ import annotations

from .format import STATE_READY_SENTINEL, load_constant_64


def build_ensure_state_init_asm() -> str:
    """Build the shared self-init subroutine called by both hook entry points.

    DBI's own startup code never explicitly clears the BSS tail this hook
    reserves its state in, so on launchers that reuse memory between
    homebrew apps (chain-loading from hbmenu, sphaira, etc. without a fresh
    zero-filled mapping) it can start out holding a previous app's leftover
    bytes. A bare nonzero ``table_lock_bss`` would then look permanently
    locked, and a bare ``table_retry_bss`` could already look exhausted.
    Both hook entry points call this once before touching either field; the
    state-ready sentinel gates a one-time self-zero so neither field is ever
    trusted before this hook has written it itself.
    """
    return f"""\
/*
 * _ensure_state_init()
 *
 * Leaf helper: zeroes the recursion lock and retry counter exactly once,
 * gated by a private sentinel distinct from the loaded-table sentinel.
 * Clobbers x9-x11 only; safe to call from either hook entry point before
 * table_lock_bss or table_retry_bss is read.
 */
.global _ensure_state_init
_ensure_state_init:
    adrp    x9, table_state_bss
    ldr     x10, [x9, #:lo12:table_state_bss]
{load_constant_64("x11", STATE_READY_SENTINEL)}\
    cmp     x10, x11
    b.eq    .Lstate_ready

    adrp    x9, table_lock_bss
    str     wzr, [x9, #:lo12:table_lock_bss]
    adrp    x9, table_retry_bss
    str     wzr, [x9, #:lo12:table_retry_bss]
    adrp    x9, table_state_bss
    str     x11, [x9, #:lo12:table_state_bss]

.Lstate_ready:
    ret
"""

"""Generate the linker script placing the hook at its code-cave address."""

from __future__ import annotations

from ..errors import BinaryFormatError
from ..structures import DebugMode, PatchAddresses, RuntimeStorageAddresses


def generate_linker_script(
    hook_address: int,
    storage: RuntimeStorageAddresses,
    addresses: PatchAddresses,
    debug_mode: DebugMode = DebugMode.NONE,
) -> str:
    """Generate linker script placing the hook code at the given address."""
    debug_symbols = ""
    if debug_mode.writes_file:
        debug_addresses = addresses.debug_file
        if debug_addresses is None:
            raise BinaryFormatError(
                "Debug file output requested but DBI filesystem helper addresses are missing"
            )
        debug_symbols = f"""get_fs_context_func = 0x{debug_addresses.get_fs_context:x};
create_file_func    = 0x{debug_addresses.create_file:x};
open_file_func      = 0x{debug_addresses.open_file:x};
set_file_size_func  = 0x{debug_addresses.set_file_size:x};
write_file_func     = 0x{debug_addresses.write_file:x};
close_handle_func   = 0x{debug_addresses.close_handle:x};
"""
    return f"""\
/* NRO translation hook linker script */
SECTIONS {{
    . = 0x{hook_address:x};
    .text : {{ *(.text) }}
}}

/* DBI helper function addresses */
read_file_to_string = 0x{addresses.read_file:x};
{debug_symbols}\
malloc_func         = 0x{addresses.malloc:x};
free_func           = 0x{addresses.free:x};
memcpy_func         = 0x{addresses.memcpy:x};

/* Resume address after replaying the displaced instruction */
hook_resume         = 0x{addresses.string_resume:x};
loader_resume       = 0x{addresses.loader_resume:x};

/* BSS storage: recursion guard, retry counter, state-ready sentinel, */
/* loaded-table sentinel, table pointer */
table_lock_bss  = 0x{storage.lock:x};
table_retry_bss = 0x{storage.retry_count:x};
table_state_bss = 0x{storage.state_ready:x};
table_init_bss  = 0x{storage.initialized:x};
table_ptr_bss   = 0x{storage.table_pointer:x};
"""

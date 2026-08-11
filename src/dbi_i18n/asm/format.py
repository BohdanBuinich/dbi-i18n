"""Wire format and file paths shared by the hook and debug assembly templates."""

from __future__ import annotations

MAX_RETRIES = 30
FS_CONTEXT_SD_HANDLE_OFFSET = 0x68

TRANS_PATH = "sdmc:/switch/DBI/translation.bin"
TRANS_PATH_LEN = len(TRANS_PATH)
DUMP_PATH = "sdmc:/switch/DBI/missing_translations.csv"
DUMP_PATH_LEN = len(DUMP_PATH)
DUMP_PATH_NOSDMC = DUMP_PATH[5:]
DUMP_MAX_FILE_SIZE = 0x100000

TABLE_VERSION = 2
TABLE_MAGIC = int.from_bytes(b"DBITRNS\0", "little")
TABLE_READY_SENTINEL = int.from_bytes(b"DBITRANS", "little")
STATE_READY_SENTINEL = int.from_bytes(b"DBISTATE", "little")
TABLE_HEADER_SIZE = 0x20
TABLE_VERSION_OFFSET = 0x08
TABLE_ENTRY_COUNT_OFFSET = 0x0C
TABLE_ENTRY_SIZE_OFFSET = 0x10
TABLE_SOURCE_DATA_OFFSET_FIELD = 0x14
TABLE_TARGET_DATA_OFFSET_FIELD = 0x18
ENTRY_SOURCE_LENGTH_OFFSET = 0x00
ENTRY_TARGET_LENGTH_OFFSET = 0x02
ENTRY_SOURCE_DATA_OFFSET = 0x04

# Translation table header:
#   0x00  8-byte magic
#   0x08  u32 format version
#   0x0c  u32 entry count
#   0x10  u32 fixed entry size
#   0x14  u32 source-data offset within each entry
#   0x18  u32 target-data offset within each entry
#   0x20  first entry
# Each entry starts with u16 source and target lengths, followed by UTF-8 data.


def load_constant_64(register: str, value: int) -> str:
    """Build a fixed four-instruction sequence loading a 64-bit constant."""
    words = tuple((value >> shift) & 0xFFFF for shift in range(0, 64, 16))
    return (
        f"    movz    {register}, #0x{words[0]:04x}\n"
        f"    movk    {register}, #0x{words[1]:04x}, lsl #16\n"
        f"    movk    {register}, #0x{words[2]:04x}, lsl #32\n"
        f"    movk    {register}, #0x{words[3]:04x}, lsl #48\n"
    )

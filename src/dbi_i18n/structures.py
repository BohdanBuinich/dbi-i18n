"""Value types shared across the patching pipeline."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class DebugMode(StrEnum):
    """Runtime diagnostics compiled into the generated hook."""

    NONE = "none"
    FILE = "file"
    CONSOLE = "console"
    BOTH = "both"

    @property
    def writes_file(self) -> bool:
        return self in (DebugMode.FILE, DebugMode.BOTH)

    @property
    def writes_console(self) -> bool:
        return self in (DebugMode.CONSOLE, DebugMode.BOTH)


@dataclass(frozen=True, slots=True)
class DebugFileAddresses:
    """DBI filesystem helpers required to append to the missing-translation CSV."""

    get_fs_context: int
    create_file: int
    open_file: int
    set_file_size: int
    write_file: int
    close_handle: int


@dataclass(frozen=True, slots=True)
class PatchAddresses:
    """Resolved DBI helper functions and hook sites."""

    read_file: int
    malloc: int
    free: int
    memcpy: int
    string_hook: int
    string_resume: int
    loader_hook: int
    loader_resume: int
    debug_file: DebugFileAddresses | None = None


@dataclass(frozen=True, slots=True)
class RuntimeStorageAddresses:
    """BSS slots reserved for runtime translation state."""

    lock: int
    retry_count: int
    state_ready: int
    initialized: int
    table_pointer: int
    end: int


@dataclass(frozen=True, slots=True)
class HookBuild:
    """Assembled runtime hook bytes."""

    code: bytes

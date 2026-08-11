"""Patches DBI NRO binaries to load translations at runtime."""

from __future__ import annotations

from .patch import patch_nro
from .structures import DebugMode

__all__ = ["DebugMode", "patch_nro"]

"""Command-line interface for the DBI runtime i18n patcher."""

from __future__ import annotations

import argparse
from pathlib import Path

from . import log
from .patch import patch_nro
from .structures import DebugMode


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Patch a DBI NRO for runtime translations")
    parser.add_argument("--nro", type=Path, required=True, help="input DBI NRO")
    parser.add_argument("--output", type=Path, required=True, help="patched NRO")
    parser.add_argument(
        "--debug",
        type=DebugMode,
        choices=tuple(DebugMode),
        default=DebugMode.NONE,
        help="none, file (missing CSV), console (trace markers), or both",
    )
    parser.add_argument("--verbose", "-v", action="store_true", help="show generated assembly")
    return parser


def main() -> None:
    args = build_parser().parse_args()
    log.configure(args.verbose)
    patch_nro(args.nro, args.output, verbose=args.verbose, debug_mode=args.debug)

"""Command-line interface for the DBI translation patcher."""

from __future__ import annotations

import argparse
from pathlib import Path

from . import log
from .runtime_hook import DebugMode
from .patcher import patch_nro


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="NRO Translation Patcher (SD Card)")
    parser.add_argument("--nro", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument(
        "--debug",
        type=DebugMode,
        choices=tuple(DebugMode),
        default=DebugMode.NONE,
        help="none, file (missing CSV), console (trace markers), or both",
    )
    parser.add_argument("--verbose", "-v", action="store_true")
    return parser


def main() -> None:
    args = build_parser().parse_args()
    log.configure(args.verbose)
    patch_nro(
        args.nro,
        args.output,
        verbose=args.verbose,
        debug_mode=args.debug,
    )

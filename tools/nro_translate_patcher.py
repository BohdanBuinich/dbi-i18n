#!/usr/bin/env python3
"""Run the DBI translation patcher from a source checkout."""

from __future__ import annotations

import sys
from pathlib import Path


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from dbi_patcher.cli import main  # noqa: E402


if __name__ == "__main__":
    main()

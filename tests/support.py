from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src"
if str(SOURCE) not in sys.path:
    sys.path.insert(0, str(SOURCE))

ORIGINAL_NRO = ROOT / "bin/DBI.898.ru.nro"
REFERENCE_NRO = Path(os.environ.get("DBI_REFERENCE_NRO", ROOT / "bin/DBI.898.ru_patched.nro"))

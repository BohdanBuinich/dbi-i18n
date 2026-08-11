from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from support import ORIGINAL_NRO, REFERENCE_NRO

from dbi_i18n.asm import build_hook
from dbi_i18n.header import parse_file
from dbi_i18n.hooks import discover_addresses
from dbi_i18n.layout import bss_storage_addresses, find_text_code_cave
from dbi_i18n.patch import patch_nro
from dbi_i18n.structures import DebugMode


@unittest.skipUnless(ORIGINAL_NRO.exists(), "DBI test fixture is not available")
class PatchIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.original = ORIGINAL_NRO.read_bytes()
        cls.sections = parse_file(ORIGINAL_NRO)
        assert cls.sections is not None

    def test_every_debug_mode_fits_the_text_code_cave(self) -> None:
        text_end = self.sections.text_offset + self.sections.text_size
        hook_address = find_text_code_cave(self.original, text_end, 512)
        capacity = text_end - hook_address
        storage = bss_storage_addresses(self.sections)

        for mode in DebugMode:
            with self.subTest(mode=mode):
                hook = build_hook(
                    hook_address,
                    storage,
                    discover_addresses(self.original, mode),
                    mode,
                )
                self.assertLessEqual(len(hook.code), capacity)

    def test_complete_patch_preserves_verified_hook_bytes(self) -> None:
        if not REFERENCE_NRO.exists():
            self.skipTest("reference patched NRO is not available")

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "patched.nro"
            patch_nro(ORIGINAL_NRO, output)
            rebuilt = output.read_bytes()

        reference = REFERENCE_NRO.read_bytes()
        self.assertEqual(len(rebuilt), len(self.original))
        self.assertEqual(rebuilt[0x855448 : 0x855841], reference[0x855448 : 0x855841])
        self.assertEqual(rebuilt[0x4EB44 : 0x4EB48], reference[0x4EB44 : 0x4EB48])
        self.assertEqual(rebuilt[0x6114B0 : 0x6114B4], reference[0x6114B0 : 0x6114B4])


if __name__ == "__main__":
    unittest.main()

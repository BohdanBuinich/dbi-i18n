from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from dbi_patcher.runtime_hook import (  # noqa: E402
    DebugMode,
    EXPECTED_HOOK_INSTR,
    EXPECTED_LOADER_READY_INSTR,
    build_hook_code,
    discover_dbi_addresses,
    find_text_free,
)
from dbi_patcher.font import (  # noqa: E402
    UKRAINIAN_CODEPOINTS,
    copy_glyph,
    copy_mirrored_glyph,
    find_embedded_font,
    patch_ukrainian_glyphs,
    patch_ukrainian_font,
)
from dbi_patcher.nro import parse_nro_file  # noqa: E402
from dbi_patcher.patcher import patch_nro  # noqa: E402


ORIGINAL = ROOT / "bin/DBI.898.ru.nro"
REFERENCE = Path("/Users/bohdanbuinich/Downloads/DBI.898.ru/DBI_patched.nro")


@unittest.skipUnless(ORIGINAL.exists(), "DBI test fixture is not available")
class RuntimeHookTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.original = ORIGINAL.read_bytes()
        cls.sections = parse_nro_file(ORIGINAL)
        assert cls.sections is not None

    def test_address_discovery_and_patch_sites(self) -> None:
        addresses = discover_dbi_addresses(self.original)
        self.assertEqual(addresses.hook, 0x4EB44)
        self.assertEqual(addresses.loader_hook, 0x6114B0)
        self.assertEqual(addresses.read_file, 0x10BED0)
        self.assertEqual(
            int.from_bytes(self.original[addresses.hook : addresses.hook + 4], "little"),
            EXPECTED_HOOK_INSTR,
        )
        self.assertEqual(
            int.from_bytes(
                self.original[addresses.loader_hook : addresses.loader_hook + 4],
                "little",
            ),
            EXPECTED_LOADER_READY_INSTR,
        )

    def test_every_debug_mode_fits_code_cave(self) -> None:
        hook_address = find_text_free(self.original, self.sections.text_size, 512)
        capacity = self.sections.text_size - hook_address
        bss_end = (
            self.sections.data_offset
            + self.sections.data_size
            + self.sections.bss_size
        )
        bss_base = (bss_end - 40) & ~7
        bss_addresses = (bss_base, bss_base + 4, bss_base + 8, bss_base + 16)

        for mode in DebugMode:
            with self.subTest(mode=mode):
                addresses = discover_dbi_addresses(self.original, mode)
                hook = build_hook_code(
                    hook_address,
                    bss_addresses,
                    addresses,
                    mode,
                )
                self.assertLessEqual(len(hook.code), capacity)

    def test_complete_output_preserves_reference_hook(self) -> None:
        if not REFERENCE.exists():
            self.skipTest("reference patched NRO is not available")
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "patched.nro"
            patch_nro(ORIGINAL, output)
            rebuilt = output.read_bytes()

        reference = REFERENCE.read_bytes()
        self.assertEqual(len(rebuilt), len(self.original))
        self.assertEqual(rebuilt[0x855448 : 0x855841], reference[0x855448 : 0x855841])
        self.assertEqual(rebuilt[0x4EB44 : 0x4EB48], reference[0x4EB44 : 0x4EB48])
        self.assertEqual(rebuilt[0x6114B0 : 0x6114B4], reference[0x6114B0 : 0x6114B4])


@unittest.skipUnless(ORIGINAL.exists(), "DBI test fixture is not available")
class FontPatcherTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.original = ORIGINAL.read_bytes()

    def test_finds_font_after_relocation_and_is_idempotent(self) -> None:
        original_font = find_embedded_font(self.original)
        self.assertIsNotNone(original_font)
        assert original_font is not None

        relocated = bytearray(b"relocated" + self.original)
        self.assertTrue(patch_ukrainian_font(relocated))
        patched_font = find_embedded_font(relocated)
        self.assertIsNotNone(patched_font)
        assert patched_font is not None
        self.assertEqual(
            patched_font.raw,
            patch_ukrainian_glyphs(original_font.raw),
        )

        first_result = bytes(relocated)
        self.assertTrue(patch_ukrainian_font(relocated))
        self.assertEqual(bytes(relocated), first_result)

    def test_changes_only_requested_glyphs(self) -> None:
        original = find_embedded_font(self.original)
        self.assertIsNotNone(original)
        assert original is not None

        patched_data = bytearray(self.original)
        self.assertTrue(patch_ukrainian_font(patched_data))
        patched = find_embedded_font(patched_data)
        self.assertIsNotNone(patched)
        assert patched is not None

        changed = {
            codepoint
            for codepoint in range(65_536)
            if original.raw[codepoint * 32 : (codepoint + 1) * 32]
            != patched.raw[codepoint * 32 : (codepoint + 1) * 32]
        }
        self.assertEqual(changed, UKRAINIAN_CODEPOINTS)
        if REFERENCE.exists():
            reference = find_embedded_font(REFERENCE.read_bytes())
            self.assertIsNotNone(reference)
            assert reference is not None
            for codepoint in UKRAINIAN_CODEPOINTS:
                start = codepoint * 32
                self.assertEqual(
                    patched.raw[start : start + 32],
                    reference.raw[start : start + 32],
                )

    def test_glyph_copy_and_mirror_operations(self) -> None:
        original = find_embedded_font(self.original)
        self.assertIsNotNone(original)
        assert original is not None
        font = bytearray(original.raw)

        copy_glyph(font, 0x0049, 0x0406)
        self.assertEqual(font[0x0406 * 32 : 0x0407 * 32], font[0x0049 * 32 : 0x004A * 32])

        copy_mirrored_glyph(font, 0x042D, 0x0404)
        source_rows = [
            int.from_bytes(font[0x042D * 32 + row * 2 : 0x042D * 32 + row * 2 + 2], "little")
            for row in range(16)
        ]
        destination_rows = [
            int.from_bytes(font[0x0404 * 32 + row * 2 : 0x0404 * 32 + row * 2 + 2], "little")
            for row in range(16)
        ]
        self.assertEqual(destination_rows, [int(f"{row:016b}"[::-1], 2) for row in source_rows])

    def test_returns_false_without_bitmap_font(self) -> None:
        data = bytearray(b"not an NRO")
        self.assertFalse(patch_ukrainian_font(data))


if __name__ == "__main__":
    unittest.main()

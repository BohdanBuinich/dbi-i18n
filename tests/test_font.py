from __future__ import annotations

import unittest

from support import ORIGINAL_NRO, REFERENCE_NRO

from dbi_i18n.font import (
    UKRAINIAN_CODEPOINTS,
    copy_glyph,
    copy_mirrored_glyph,
    find_embedded_font,
    patch_ukrainian_font,
    patch_ukrainian_glyphs,
)


@unittest.skipUnless(ORIGINAL_NRO.exists(), "DBI test fixture is not available")
class FontPatcherTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.original = ORIGINAL_NRO.read_bytes()

    def test_finds_relocated_font_and_is_idempotent(self) -> None:
        original_font = find_embedded_font(self.original)
        self.assertIsNotNone(original_font)
        assert original_font is not None

        relocated = bytearray(b"relocated" + self.original)
        self.assertTrue(patch_ukrainian_font(relocated))
        patched_font = find_embedded_font(relocated)
        self.assertIsNotNone(patched_font)
        assert patched_font is not None
        self.assertEqual(patched_font.raw, patch_ukrainian_glyphs(original_font.raw))

        first_result = bytes(relocated)
        self.assertTrue(patch_ukrainian_font(relocated))
        self.assertEqual(bytes(relocated), first_result)

    def test_changes_only_ukrainian_glyphs(self) -> None:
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

        if REFERENCE_NRO.exists():
            reference = find_embedded_font(REFERENCE_NRO.read_bytes())
            self.assertIsNotNone(reference)
            assert reference is not None
            for codepoint in UKRAINIAN_CODEPOINTS:
                start = codepoint * 32
                self.assertEqual(
                    patched.raw[start : start + 32],
                    reference.raw[start : start + 32],
                )

    def test_copy_and_mirror_operations(self) -> None:
        embedded = find_embedded_font(self.original)
        self.assertIsNotNone(embedded)
        assert embedded is not None
        font = bytearray(embedded.raw)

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

    def test_rejects_data_without_a_supported_font(self) -> None:
        self.assertFalse(patch_ukrainian_font(bytearray(b"not an NRO")))


if __name__ == "__main__":
    unittest.main()

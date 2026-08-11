from __future__ import annotations

import unittest

from support import ORIGINAL_NRO

from dbi_i18n.errors import BinaryFormatError
from dbi_i18n.header import parse_header
from dbi_i18n.layout import find_text_code_cave


class LayoutTests(unittest.TestCase):
    def test_rejects_invalid_code_cave_boundary(self) -> None:
        with self.assertRaises(BinaryFormatError):
            find_text_code_cave(b"\0" * 16, 17, 4)

    @unittest.skipUnless(ORIGINAL_NRO.exists(), "DBI test fixture is not available")
    def test_finds_aligned_code_cave_in_fixture(self) -> None:
        data = ORIGINAL_NRO.read_bytes()
        sections = parse_header(data)
        self.assertIsNotNone(sections)
        assert sections is not None

        text_end = sections.text_offset + sections.text_size
        address = find_text_code_cave(data, text_end, 512)
        self.assertEqual(address % 8, 0)
        self.assertGreaterEqual(text_end - address, 512)


if __name__ == "__main__":
    unittest.main()

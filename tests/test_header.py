from __future__ import annotations

import unittest

from support import ORIGINAL_NRO

from dbi_i18n.header import parse_file, parse_header


class NroHeaderTests(unittest.TestCase):
    def test_rejects_data_without_the_nro0_magic(self) -> None:
        self.assertIsNone(parse_header(b"\0" * 0x40))

    def test_rejects_truncated_data(self) -> None:
        self.assertIsNone(parse_header(b"\0" * 0x10))

    @unittest.skipUnless(ORIGINAL_NRO.exists(), "DBI test fixture is not available")
    def test_parses_fixture_sections(self) -> None:
        sections = parse_file(ORIGINAL_NRO)
        self.assertIsNotNone(sections)
        assert sections is not None
        self.assertEqual(sections.text_offset, 0)
        self.assertGreater(sections.text_size, 0)
        self.assertGreater(sections.ro_size, 0)
        self.assertGreater(sections.data_size, 0)
        self.assertGreater(sections.bss_size, 0)
        # file_size covers only the NRO proper; ASET/NACP data is appended after it.
        self.assertLessEqual(sections.file_size, ORIGINAL_NRO.stat().st_size)


if __name__ == "__main__":
    unittest.main()

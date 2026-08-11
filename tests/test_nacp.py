from __future__ import annotations

import unittest

from support import ORIGINAL_NRO

from dbi_i18n.nacp import read_version


class NacpTests(unittest.TestCase):
    @unittest.skipUnless(ORIGINAL_NRO.exists(), "DBI test fixture is not available")
    def test_reads_fixture_version(self) -> None:
        self.assertEqual(read_version(ORIGINAL_NRO.read_bytes()), "898")


if __name__ == "__main__":
    unittest.main()

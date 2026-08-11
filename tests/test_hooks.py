from __future__ import annotations

import unittest

from support import ORIGINAL_NRO

from dbi_i18n.hooks import LOADER_HOOK_INSTRUCTION, STRING_HOOK_INSTRUCTION, discover_addresses
from dbi_i18n.structures import DebugMode


@unittest.skipUnless(ORIGINAL_NRO.exists(), "DBI test fixture is not available")
class AddressDiscoveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.data = ORIGINAL_NRO.read_bytes()

    def test_finds_runtime_helpers_and_hook_sites(self) -> None:
        addresses = discover_addresses(self.data)

        self.assertEqual(addresses.string_hook, 0x4EB44)
        self.assertEqual(addresses.loader_hook, 0x6114B0)
        self.assertEqual(addresses.read_file, 0x10BED0)
        self.assertEqual(
            int.from_bytes(self.data[addresses.string_hook : addresses.string_hook + 4], "little"),
            STRING_HOOK_INSTRUCTION,
        )
        self.assertEqual(
            int.from_bytes(self.data[addresses.loader_hook : addresses.loader_hook + 4], "little"),
            LOADER_HOOK_INSTRUCTION,
        )

    def test_file_debug_helpers_are_discovered_only_when_needed(self) -> None:
        self.assertIsNone(discover_addresses(self.data, DebugMode.CONSOLE).debug_file)
        self.assertIsNotNone(discover_addresses(self.data, DebugMode.FILE).debug_file)


if __name__ == "__main__":
    unittest.main()

from __future__ import annotations

import unittest

from dbi_i18n.errors import AddressRangeError, BinaryFormatError
from dbi_i18n.linking import encode_branch_link, validate_instruction


class LinkingTests(unittest.TestCase):
    def test_encodes_forward_branch_with_link(self) -> None:
        self.assertEqual(encode_branch_link(0x1000, 0x1100), 0x94000040)

    def test_rejects_unaligned_branch_target(self) -> None:
        with self.assertRaises(AddressRangeError):
            encode_branch_link(0x1000, 0x1102)

    def test_rejects_instruction_outside_input(self) -> None:
        with self.assertRaises(BinaryFormatError):
            validate_instruction(b"\0" * 4, 4, 0, "test")


if __name__ == "__main__":
    unittest.main()

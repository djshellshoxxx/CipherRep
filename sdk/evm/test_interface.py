"""Text check of the VerifierStatus ordering in the EVM interface stub.

No Solidity toolchain is used; the enum is read from the source file.
"""

import re
import unittest
from pathlib import Path

SDK = Path(__file__).resolve().parent.parent


def enum_members():
    source = (SDK / "evm" / "ICipherRepVerifier.sol").read_text(encoding="utf-8")
    body = re.search(r"\benum\s+VerifierStatus\s*\{([^}]*)\}", source).group(1)
    body = re.sub(r"//[^\n]*|/\*.*?\*/", "", body, flags=re.S)
    return [name.strip() for name in body.split(",") if name.strip()]


def c_statuses():
    header = (SDK / "c" / "cipherrep.h").read_text(encoding="utf-8")
    found = re.findall(r"^#define\s+CR_STATUS_(\w+)\s+(\d+)\s*$", header, flags=re.M)
    return {int(value): name for name, value in found}


class VerifierStatusOrdering(unittest.TestCase):
    def test_zero_value_is_not_a_verdict(self):
        self.assertEqual(enum_members()[0], "UNSPECIFIED")

    def test_verdicts_match_c_status_numbers(self):
        members = enum_members()
        statuses = c_statuses()
        # CR_STATUS_CONTINUE (6) is a gate result, not a primary verifier status.
        self.assertEqual(members[1:], [statuses[value] for value in range(1, 6)])
        self.assertEqual(len(members), 6)


if __name__ == "__main__":
    unittest.main()

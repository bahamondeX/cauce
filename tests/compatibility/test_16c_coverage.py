"""Reject unsupported operational matrix claims without calling the live verifier."""
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
CHECK = runpy.run_path(str(ROOT / "scripts/check-16c-coverage.py"))
MATRIX = CHECK["MATRIX"].read_text()
VALIDATE = CHECK["validate"]


class CoverageTests(unittest.TestCase):
    def test_current_matrix(self):
        result = VALIDATE(MATRIX)
        self.assertEqual(len(result["profiles"]), 6)
        self.assertEqual(len(result["partial_registrations"]), 6)

    def test_imap_claim_requires_verified_post_upgrade_state(self):
        original = CHECK["read"]

        def wrong_state(path):
            record = original(path)
            if path == CHECK["IMAP_STARTTLS"]:
                record["observations"][0]["state_after"] = "AUTH"
            return record

        with patch.dict(VALIDATE.__globals__, {"read": wrong_state}):
            with self.assertRaisesRegex(ValueError, "incomplete IMAP STARTTLS observations"):
                VALIDATE(MATRIX)

    def test_udp_claim_requires_an_expiry_witness(self):
        original = CHECK["read"]

        def missing_expiry(path):
            record = original(path)
            if path == CHECK["UDP_IDLE"]:
                record["observations"][0]["expiry_witness"] = ""
            return record

        with patch.dict(VALIDATE.__globals__, {"read": missing_expiry}):
            with self.assertRaisesRegex(ValueError, "incomplete UDP idle observations"):
                VALIDATE(MATRIX)

    def test_duplicate_obligation(self):
        row = next(line for line in MATRIX.splitlines() if line.startswith("| http-tls |"))
        with self.assertRaisesRegex(ValueError, "duplicate obligation"):
            VALIDATE(MATRIX.replace(row, f"{row}\n{row}", 1))

    def test_missing_evidence(self):
        with self.assertRaisesRegex(ValueError, "evidence missing"):
            VALIDATE(MATRIX.replace("coverage-extension.json#profiles/core",
                                    "missing.json#profiles/core", 1))

    def test_other_profile_cannot_support_a_claim(self):
        with self.assertRaisesRegex(ValueError, "claim lacks supporting observations"):
            VALIDATE(MATRIX.replace("coverage-extension.json#profiles/core",
                                    "coverage-extension.json#profiles/web", 1))

    def test_pass_count_without_successful_observation_is_rejected(self):
        original = CHECK["read"]

        def missing_test(path):
            record = original(path)
            if path.name == "coverage-extension.json":
                record["profiles"]["core"]["log"] = ["FAILED"]
            return record

        with patch.dict(VALIDATE.__globals__, {"read": missing_test}):
            with self.assertRaisesRegex(ValueError, "functional observations missing or failed"):
                VALIDATE(MATRIX)

    def test_diagnostic_cannot_claim_exact(self):
        with self.assertRaisesRegex(ValueError, "exact proofs belong to the live verifier"):
            VALIDATE(MATRIX.replace("| stream | partial |", "| stream | exact |", 1))

    def test_documentation_alone_cannot_prove_wire_behavior(self):
        with self.assertRaisesRegex(ValueError, "claim lacks supporting observations"):
            VALIDATE(MATRIX.replace("[Recibo](coverage-extension.json#profiles/edge)",
                                    "[Recibo](../linux-arm64-edge-acme/QUIC.md)", 1)
                     .replace("[HTTP/3](coverage-extension.json#profiles/edge)",
                              "[HTTP/3](../linux-arm64-edge-http3/README.md)", 1))


if __name__ == "__main__":
    unittest.main()

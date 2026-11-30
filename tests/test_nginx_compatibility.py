"""The Milestone 11 comparisons remain accessible as historical subset evidence."""
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
AUDIT = runpy.run_path(str(ROOT / "scripts/nginx-gap-audit.py"))
REPORT = "bench/program/evidence/milestone-11/internal-proof.json"
MODULE = "ngx_http_core_module"


class CompatibilityEvidence(unittest.TestCase):
    def test_historical_internal_observations_are_preserved(self):
        report = json.loads((ROOT / REPORT).read_text())
        self.assertTrue(report["passed"])
        self.assertEqual(len(report["modules"][0]["cases"]), 7)
        self.assertEqual(len(report["modules"][0]["configuration_rejections"]), 3)
        mapping = {"status": "partial", "historical_evidence": REPORT}
        entry = AUDIT["coverage"](MODULE, "internal", mapping, "oss")
        self.assertFalse(entry["verified_equivalent"])
        self.assertIn({"scope": "historical behavior subset", "path": REPORT}, entry["evidence"])

    def test_registry_cannot_promote_saved_registration_or_module(self):
        mapping = {"status": "verified_equivalent", "verification": {"differential_report": REPORT}}
        for directive, expected in ((None, "module aggregation"), ("internal", "registration")):
            with self.subTest(directive=directive), self.assertRaisesRegex(ValueError, expected):
                AUDIT["coverage"](MODULE, directive, mapping, "oss")

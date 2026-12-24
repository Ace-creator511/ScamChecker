"""Permanent standard-library regression tests for scam_checker.py."""

import json
import subprocess
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scam_checker.py"
CASES_PATH = Path(__file__).with_name("regression_cases.json")

with CASES_PATH.open(encoding="utf-8") as cases_file:
    SUITE_DATA = json.load(cases_file)
CASES = SUITE_DATA["cases"]


def _case_test(case):
    def test_case(self):
        with self.subTest(test_id=case["test_id"], category=case["category"]):
            result = subprocess.run(
                [sys.executable, str(SCRIPT)],
                input=case["input"],
                text=True,
                capture_output=True,
                cwd=ROOT,
                check=False,
                timeout=10,
            )
            self.assertEqual(
                result.returncode,
                0,
                msg=(
                    f"{case['test_id']} exited {result.returncode}; "
                    f"stderr={result.stderr!r}"
                ),
            )
            verdict = result.stdout.strip()
            self.assertTrue(verdict, f"{case['test_id']} produced no verdict")
            self.assertTrue(
                verdict.startswith(case["expected_verdict"]),
                msg=(
                    f"{case['test_id']} expected verdict prefix "
                    f"{case['expected_verdict']!r}, got {verdict!r}"
                ),
            )

            normalized_verdict = verdict.casefold()
            for evidence in case.get("required_evidence", []):
                with self.subTest(required_evidence=evidence):
                    self.assertIn(
                        evidence.casefold(),
                        normalized_verdict,
                        msg=f"{case['test_id']} omitted required evidence {evidence!r}",
                    )
            for claim in case.get("forbidden_claims", []):
                with self.subTest(forbidden_claim=claim):
                    self.assertNotIn(
                        claim.casefold(),
                        normalized_verdict,
                        msg=f"{case['test_id']} invented or contradicted {claim!r}",
                    )

    test_case.__name__ = "test_case_" + case["test_id"].lower()
    test_case.__doc__ = f"Check {case['test_id']} ({case['category']})."
    return test_case


class ScamCheckerRegressionTests(unittest.TestCase):
    def test_dataset_provenance_and_identifiers(self):
        identifiers = [case["test_id"] for case in CASES]
        self.assertEqual(len(identifiers), len(set(identifiers)), "test IDs must be unique")
        self.assertEqual(len(CASES), SUITE_DATA["counts"]["suite_total"])

        source_types = [case["source"]["type"] for case in CASES]
        counts = {
            source_type: source_types.count(source_type)
            for source_type in ("saved_fixture", "historical_exact_case", "supplemental")
        }
        self.assertEqual(counts["saved_fixture"], 13)
        self.assertEqual(counts["historical_exact_case"], 37)
        self.assertEqual(counts["supplemental"], 4)
        self.assertEqual(
            counts["saved_fixture"] + counts["historical_exact_case"],
            SUITE_DATA["counts"]["previously_tested_total"],
        )

    def test_saved_fixture_inputs_match_preserved_files(self):
        fixture_cases = [case for case in CASES if case["source"]["type"] == "saved_fixture"]
        self.assertEqual(len(fixture_cases), 13)
        for case in fixture_cases:
            fixture_path = (ROOT / case["source"]["path"]).resolve()
            self.assertEqual(fixture_path.parent, (ROOT / "testcases").resolve())
            self.assertEqual(
                fixture_path.read_text(encoding="utf-8").strip(),
                case["input"],
                msg=f"{case['test_id']} no longer matches {case['source']['path']}",
            )


for _case in CASES:
    setattr(
        ScamCheckerRegressionTests,
        "test_case_" + _case["test_id"].lower(),
        _case_test(_case),
    )


if __name__ == "__main__":
    unittest.main(verbosity=2)

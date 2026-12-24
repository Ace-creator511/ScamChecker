"""Data-driven STL-002 evidence-grounding regressions."""

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CASES_PATH = Path(__file__).with_name("stl002_evidence_cases.json")
SCRIPT = Path(os.environ.get("SCAM_CHECKER_SCRIPT", ROOT / "scam_checker.py")).resolve()

if SCRIPT.parent != ROOT:
    raise RuntimeError("SCAM_CHECKER_SCRIPT must point to a checker in ScamChecker/")
if not SCRIPT.is_file():
    raise RuntimeError("checker script does not exist: {}".format(SCRIPT))

with CASES_PATH.open(encoding="utf-8") as cases_file:
    CASES = json.load(cases_file)["cases"]


class STL002EvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        print("STL-002 supplemental checker target: {}".format(SCRIPT), flush=True)

    def test_case_catalogue_has_unique_ids_and_all_eight_defects(self):
        case_ids = [case["case_id"] for case in CASES]
        self.assertEqual(len(case_ids), len(set(case_ids)))
        self.assertEqual(
            {case["defect"] for case in CASES},
            {"STL-002-A", "STL-002-B", "STL-002-C", "STL-002-D",
             "STL-002-E", "STL-002-F", "STL-002-G", "STL-002-H"},
        )
        for defect in ("STL-002-A", "STL-002-B", "STL-002-C", "STL-002-D",
                       "STL-002-E", "STL-002-F", "STL-002-G", "STL-002-H"):
            kinds = {case["kind"] for case in CASES if case["defect"] == defect}
            self.assertTrue(any("positive" in kind for kind in kinds), defect)
            self.assertTrue(any("near_miss" in kind for kind in kinds), defect)

    def test_checker_path_is_the_selected_existing_file(self):
        self.assertEqual(SCRIPT.parent, ROOT)
        self.assertTrue(SCRIPT.is_file())


def _make_case_test(case):
    def test_case(self):
        with self.subTest(case_id=case["case_id"], defect=case["defect"]):
            try:
                result = subprocess.run(
                    [sys.executable, "-B", str(SCRIPT)],
                    input=case["input"],
                    text=True,
                    capture_output=True,
                    cwd=ROOT,
                    check=False,
                    timeout=10,
                )
            except subprocess.TimeoutExpired as exc:
                self.fail("{} timed out after 10 seconds: {!r}".format(case["case_id"], exc))

            self.assertEqual(
                result.returncode,
                0,
                msg="{} exited {}; stderr={!r}".format(case["case_id"], result.returncode, result.stderr),
            )
            verdict = result.stdout.strip()
            self.assertTrue(verdict, "{} produced no verdict".format(case["case_id"]))
            self.assertTrue(
                verdict.startswith(case["expected_prefix"]),
                msg="{} expected category {!r}, got {!r}".format(
                    case["case_id"], case["expected_prefix"], verdict
                ),
            )
            normalized = verdict.casefold()
            for evidence in case.get("required", []):
                with self.subTest(case_id=case["case_id"], required=evidence):
                    self.assertIn(evidence.casefold(), normalized, verdict)
            for claim in case.get("forbidden", []):
                with self.subTest(case_id=case["case_id"], forbidden=claim):
                    self.assertNotIn(claim.casefold(), normalized, verdict)

    test_case.__name__ = "test_" + case["case_id"].lower()
    test_case.__doc__ = "{} ({}, {}).".format(case["case_id"], case["defect"], case["kind"])
    return test_case


for _case in CASES:
    setattr(STL002EvidenceTests, "test_" + _case["case_id"].lower(), _make_case_test(_case))


if __name__ == "__main__":
    unittest.main(verbosity=2)

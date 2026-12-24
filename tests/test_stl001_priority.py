"""Separate STL-001 overlap regressions; target selected by environment."""

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CASES_PATH = Path(__file__).with_name("stl001_priority_cases.json")
SCRIPT = Path(os.environ.get("SCAM_CHECKER_SCRIPT", ROOT / "scam_checker.py")).resolve()

if SCRIPT.parent != ROOT:
    raise RuntimeError("SCAM_CHECKER_SCRIPT must point to a checker in ScamChecker/")
if not SCRIPT.is_file():
    raise RuntimeError("checker script does not exist: {}".format(SCRIPT))

with CASES_PATH.open(encoding="utf-8") as cases_file:
    CASES = json.load(cases_file)["cases"]


def _case_test(case):
    def test_case(self):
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

        verdict = result.stdout.strip()
        self.assertEqual(
            result.returncode,
            0,
            msg="{} exited {}; stderr={!r}; stdout={!r}".format(
                case["case_id"], result.returncode, result.stderr, verdict
            ),
        )
        self.assertTrue(verdict, "{} produced no verdict".format(case["case_id"]))

        for evidence in case["required"]:
            with self.subTest(case_id=case["case_id"], required=evidence):
                self.assertIn(
                    evidence.casefold(),
                    verdict.casefold(),
                    msg="{} omitted {!r}; actual verdict={!r}".format(
                        case["case_id"], evidence, verdict
                    ),
                )
        for phrase in case["forbidden"]:
            with self.subTest(case_id=case["case_id"], forbidden=phrase):
                self.assertNotIn(
                    phrase.casefold(),
                    verdict.casefold(),
                    msg="{} contained forbidden {!r}; actual verdict={!r}".format(
                        case["case_id"], phrase, verdict
                    ),
                )

    test_case.__name__ = "test_" + case["case_id"].lower()
    test_case.__doc__ = "{}: {}".format(case["case_id"], case["purpose"])
    return test_case


class STL001PriorityTests(unittest.TestCase):
    def test_catalogue_has_ten_confirmed_cases_and_seven_near_misses(self):
        ids = [case["case_id"] for case in CASES]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(sum(c["kind"] == "confirmed_suppression" for c in CASES), 10)
        self.assertEqual(sum(c["kind"] == "near_miss" for c in CASES), 7)


for _case in CASES:
    setattr(STL001PriorityTests, "test_" + _case["case_id"].lower(), _case_test(_case))


if __name__ == "__main__":
    unittest.main()

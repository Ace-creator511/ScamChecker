import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

SCRIPT = Path(os.environ.get(
    "SCAM_CHECKER_SCRIPT",
    str(ROOT / "scam_checker.py")
)).resolve()

CASES = json.loads(
    (ROOT / "tests/stl006_phase_b_cases.json").read_text()
)

CODE_WARNING = (
    "Suspicious: the message asks you to share "
    "a verification code."
)

PHISHING_WARNING = "Likely account-reset phishing:"

NORMALIZATION_NOTICE = "Unicode-normalized analysis"


class STL006PhaseBTests(unittest.TestCase):
    pass


def make_test(case):
    def test(self):
        result = subprocess.run(
            [sys.executable, "-B", str(SCRIPT)],
            input=case["input"],
            encoding="utf-8",
            capture_output=True,
            timeout=5
        )

        self.assertEqual(result.returncode, 0)
        verdict = result.stdout.casefold()
        self.assertTrue(verdict.strip())

        self.assertEqual(
            CODE_WARNING.casefold() in verdict,
            case["expect_code_warning"],
            f"Unexpected code warning: {result.stdout}"
        )

        self.assertEqual(
            PHISHING_WARNING.casefold() in verdict,
            case["expect_phishing_warning"],
            f"Unexpected phishing warning: {result.stdout}"
        )

        self.assertEqual(
            NORMALIZATION_NOTICE.casefold() in verdict,
            case["expect_normalization_notice"],
            f"Unexpected normalization notice: {result.stdout}"
        )

        if case["expect_code_warning"]:
            self.assertIn("keep the code private", verdict)

        if case["expect_phishing_warning"]:
            self.assertIn("supplied link", verdict)

    return test


for case in CASES:
    setattr(
        STL006PhaseBTests,
        "test_" + case["case_id"].lower(),
        make_test(case)
    )


if __name__ == "__main__":
    unittest.main()

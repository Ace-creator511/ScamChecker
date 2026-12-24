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
    (ROOT / "tests/stl006_phase_e_cases.json").read_text()
)

LABELS = {
    "celebrity": "Likely celebrity impersonation scam:",
    "giveaway": "Likely fraudulent giveaway:",
    "celebrity_giveaway": "Likely celebrity giveaway scam:",
    "unverified_identity": "Unverified celebrity identity:",
    "financial_risk": "Suspicious romance-related financial request:",
    "romance": "Likely romance scam:",
    "investment": "Likely investment scam:",
    "recovery": "Likely recovery scam:",
    "law": "Likely law enforcement impersonation scam:",
    "payment": "Likely payment impersonation scam:",
    "job": "Likely job scam:",
    "employment_fee":
        "Suspicious: employment-related upfront payment request.",
    "sensitive_information":
        "Suspicious: employment-related sensitive-information request.",
    "verification_code":
        "Suspicious: the message asks you to share a verification code."
}


class STL006PhaseETests(unittest.TestCase):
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

        self.assertEqual(result.returncode, 0, result.stderr)

        verdict = result.stdout.casefold()
        self.assertTrue(verdict.strip())

        actual = {
            name for name, label in LABELS.items()
            if label.casefold() in verdict
        }

        self.assertEqual(
            actual,
            set(case["expected_warnings"]),
            f"Unexpected verdict: {result.stdout}"
        )

        for evidence in case["required"]:
            self.assertIn(evidence.casefold(), verdict)

        for claim in case["forbidden"]:
            self.assertNotIn(claim.casefold(), verdict)

    return test


for case in CASES:
    setattr(
        STL006PhaseETests,
        "test_" + case["case_id"].lower(),
        make_test(case)
    )


if __name__ == "__main__":
    unittest.main()

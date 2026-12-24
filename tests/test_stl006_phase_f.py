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
    (ROOT / "tests/stl006_phase_f_cases.json").read_text()
)

LABELS = {
    "investment": "Likely investment scam:",
    "recovery": "Likely recovery scam:",
    "law": "Likely law enforcement impersonation scam:",
    "payment": "Likely payment impersonation scam:",
    "account_reset": "Likely account-reset phishing:",
    "job": "Likely job scam:",
    "employment_fee":
        "Suspicious: employment-related upfront payment request.",
    "sensitive_information":
        "Suspicious: employment-related sensitive-information request.",
    "verification_code":
        "Suspicious: the message asks you to share a verification code.",
    "celebrity": "Likely celebrity impersonation scam:",
    "giveaway": "Likely fraudulent giveaway:",
    "celebrity_giveaway": "Likely celebrity giveaway scam:",
    "romance": "Likely romance scam:",
    "financial_risk": "Suspicious romance-related financial request:"
}

COMBINED = {
    "Likely law enforcement impersonation and recovery scam:":
        {"law", "recovery"},
    "Likely romance-related financial manipulation and investment scam:":
        {"romance", "investment"}
}


class STL006PhaseFTests(unittest.TestCase):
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

        actual = set()

        for name, label in LABELS.items():
            count = verdict.count(label.casefold())

            self.assertLessEqual(
                count, 1,
                f"Duplicate warning: {label}"
            )

            if count:
                actual.add(name)

        for label, categories in COMBINED.items():
            count = verdict.count(label.casefold())

            self.assertLessEqual(
                count, 1,
                f"Duplicate combined warning: {label}"
            )

            if count:
                actual.update(categories)

        self.assertEqual(
            actual,
            set(case["expected_warnings"]),
            f"Unexpected verdict: {result.stdout}"
        )

        if "payment" in actual:
            self.assertNotIn("212-555-0100", verdict)

    return test


for case in CASES:
    setattr(
        STL006PhaseFTests,
        "test_" + case["case_id"].lower(),
        make_test(case)
    )


if __name__ == "__main__":
    unittest.main()

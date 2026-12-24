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
    (ROOT / "tests/stl006_phase_a_cases.json").read_text()
)


class STL006PhaseATests(unittest.TestCase):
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

        verdict = result.stdout.strip().casefold()
        self.assertTrue(verdict)

        if case["expected_prefix"] is not None:
            self.assertTrue(
                verdict.startswith(case["expected_prefix"].casefold()),
                f"Unexpected verdict: {result.stdout}"
            )

        for evidence in case["required"]:
            self.assertIn(evidence.casefold(), verdict)

        for claim in case["forbidden"]:
            self.assertNotIn(claim.casefold(), verdict)

    return test


for case in CASES:
    setattr(
        STL006PhaseATests,
        "test_" + case["case_id"].lower(),
        make_test(case)
    )


if __name__ == "__main__":
    unittest.main()

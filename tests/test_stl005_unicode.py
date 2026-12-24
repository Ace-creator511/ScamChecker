import json
import os
import subprocess
import sys
import unittest
import unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = Path(os.environ.get(
    "SCAM_CHECKER_SCRIPT",
    str(ROOT / "scam_checker.py")
)).resolve()

LIMIT = 16384

NOTICE = (
    "Unicode-normalized analysis "
    "(quotations in this section are normalized, "
    "not verbatim original text):"
)

POSITIVE_IDS = (
    "F007", "F011", "F012", "H001", "H007",
    "H013", "H014", "H024", "H032"
)


def find_cases(obj):
    if isinstance(obj, dict):
        if "test_id" in obj:
            yield obj
        for value in obj.values():
            yield from find_cases(value)
    elif isinstance(obj, list):
        for item in obj:
            yield from find_cases(item)


CASES = {
    case["test_id"]: case
    for case in find_cases(json.loads(
        (ROOT / "tests/regression_cases.json").read_text()
    ))
}


def fullwidth(message):
    return "".join(
        chr(ord(c) + 0xFEE0)
        if 33 <= ord(c) <= 126 else c
        for c in message
    )


VARIANTS = {
    "nbsp": lambda text: text.replace(" ", "\u00a0"),
    "thin_space": lambda text: text.replace(" ", "\u2009"),
    "fullwidth": fullwidth,
}


def comparison_text(text):
    return "".join(
        " " if unicodedata.category(c) == "Zs"
        else chr(ord(c) - 0xFEE0)
        if 0xFF01 <= ord(c) <= 0xFF5E
        else c
        for c in text
    ).casefold()


class STL005UnicodeTests(unittest.TestCase):

    def run_checker(self, message):
        return subprocess.run(
            [sys.executable, "-B", str(SCRIPT)],
            input=message,
            encoding="utf-8",
            capture_output=True,
            timeout=5
        )

    def assert_verification_warning(self, message):
        result = self.run_checker(message)
        self.assertEqual(result.returncode, 0)
        self.assertIn(NOTICE, result.stdout)
        self.assertIn(
            "asks you to share a verification code",
            result.stdout
        )

    def verification_message(self):
        return " ".join((
            "Please", "send", "me", "the",
            "verification", "code", "you", "just",
            "received."
        ))

    def test_zero_width_space(self):
        self.assert_verification_warning(
            self.verification_message().replace(
                "verification", "veri\u200bfication"
            )
        )

    def test_zero_width_joiner(self):
        self.assert_verification_warning(
            self.verification_message().replace(
                "verification", "veri\u200dfication"
            )
        )

    def test_soft_hyphen(self):
        self.assert_verification_warning(
            self.verification_message().replace(
                "verification", "veri\u00adfication"
            )
        )

    def test_mixed_script_lookalike(self):
        self.assert_verification_warning(
            self.verification_message().replace(
                "code", "c\u043ede"
            )
        )

    def assert_neutral(self, message):
        result = self.run_checker(message)
        self.assertEqual(result.returncode, 0)
        self.assertIn(
            "No verification-code request detected",
            result.stdout
        )
        self.assertNotIn(NOTICE, result.stdout)

    def test_accented_text(self):
        self.assert_neutral("Caf\u00e9, ma\u00f1ana.")

    def test_decomposed_text(self):
        self.assert_neutral(
            unicodedata.normalize(
                "NFD", "Caf\u00e9, ma\u00f1ana."
            )
        )

    def test_chinese_text(self):
        self.assert_neutral("\u4f60\u597d\uff0c\u4e16\u754c")

    def test_emoji(self):
        self.assert_neutral("\U0001f600" * 10)

    def test_invisible_only(self):
        result = self.run_checker("\u200b" * 10)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout.strip(), "")

    def test_invisible_and_whitespace_only(self):
        result = self.run_checker(
            " \u200b\u200d\u00ad\ufeff "
        )
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout.strip(), "")

    def test_resource_exact_limit(self):
        result = self.run_checker("\uff41" * LIMIT)
        self.assertEqual(result.returncode, 0)

    def test_resource_above_limit(self):
        result = self.run_checker("\uff41" * (LIMIT + 1))
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout.strip(), "")

    def test_no_duplicate_payment_warning(self):
        message = CASES["F007"]["input"].replace(" ", "\u00a0")
        result = self.run_checker(message)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(
            result.stdout.count(
                "Likely payment impersonation scam:"
            ), 1
        )

    def test_original_romance_evidence_preserved(self):
        message = CASES["H032"]["input"].replace(" ", "\u00a0")
        result = self.run_checker(message)
        self.assertEqual(result.returncode, 0)
        self.assertIn(
            "shipment\u00a0will\u00a0be\u00a0destroyed",
            result.stdout
        )


def make_positive_test(case_id, variant):
    def test(self):
        case = CASES[case_id]
        result = self.run_checker(
            VARIANTS[variant](case["input"])
        )
        self.assertEqual(result.returncode, 0)

        verdict = comparison_text(result.stdout)

        self.assertIn(
            case["expected_verdict"].casefold(),
            verdict
        )

        for evidence in case.get("required_evidence", []):
            self.assertIn(
                comparison_text(evidence),
                verdict
            )

        for prohibited in case.get("forbidden_claims", []):
            self.assertNotIn(
                comparison_text(prohibited),
                verdict
            )

        if variant == "fullwidth":
            self.assertIn(NOTICE, result.stdout)

    return test


def make_negative_test(variant):
    def test(self):
        case = CASES["F010"]
        result = self.run_checker(
            VARIANTS[variant](case["input"])
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn(
            case["expected_verdict"].casefold(),
            result.stdout.casefold()
        )
        self.assertNotIn(NOTICE, result.stdout)

    return test


for case_id in POSITIVE_IDS:
    for variant in VARIANTS:
        setattr(
            STL005UnicodeTests,
            f"test_{case_id.lower()}_{variant}",
            make_positive_test(case_id, variant)
        )

for variant in VARIANTS:
    setattr(
        STL005UnicodeTests,
        f"test_negative_f010_{variant}",
        make_negative_test(variant)
    )


if __name__ == "__main__":
    unittest.main()

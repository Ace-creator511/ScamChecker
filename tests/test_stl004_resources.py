import os
import runpy
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = Path(os.environ.get(
    "SCAM_CHECKER_SCRIPT",
    str(ROOT / "scam_checker.py")
)).resolve()

LIMIT = 16384


class STL004ResourceTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.check = staticmethod(
            runpy.run_path(str(SCRIPT))["check_message"]
        )

    def run_checker(self, message):
        return subprocess.run(
            [sys.executable, "-B", str(SCRIPT)],
            input=message,
            encoding="utf-8",
            capture_output=True,
            timeout=5
        )

    def assert_accepted(self, message):
        result = self.run_checker(message)
        self.assertEqual(result.returncode, 0)
        self.assertTrue(result.stdout.strip())

    def assert_oversized(self, message):
        result = self.run_checker(message)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout.strip(), "")
        self.assertIn("Message not analyzed", result.stderr)
        self.assertIn("16,384", result.stderr)

    def test_normal_input(self):
        self.assert_accepted("a" * 20)

    def test_empty_input(self):
        result = self.run_checker("")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout.strip(), "")
        self.assertIn("No message entered", result.stderr)

    def test_whitespace_only(self):
        result = self.run_checker(" " * 20)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout.strip(), "")
        self.assertIn("No message entered", result.stderr)

    def test_below_limit(self):
        self.assert_accepted("a" * (LIMIT - 1))

    def test_exact_limit(self):
        self.assert_accepted("a" * LIMIT)

    def test_above_limit(self):
        self.assert_oversized("a" * (LIMIT + 1))

    def test_large_input(self):
        self.assert_oversized("a" * 50000)

    def test_oversized_whitespace_padding(self):
        self.assert_oversized("a" + " " * LIMIT)

    def test_oversized_scam_indicators(self):
        message = " ".join(
            ("send", "the", "verification", "code")
        )
        self.assert_oversized(message + " " * LIMIT)

    def test_unicode_exact_limit(self):
        self.assert_accepted(chr(0x1F600) * LIMIT)

    def test_unicode_above_limit(self):
        self.assert_oversized(chr(0x1F600) * (LIMIT + 1))

    def test_direct_invalid_types(self):
        for value in (None, 123, [], {}, b"test"):
            with self.subTest(value=value):
                with self.assertRaises(TypeError):
                    self.check(value)

    def test_direct_empty_input(self):
        with self.assertRaises(ValueError):
            self.check("")

    def test_direct_whitespace_input(self):
        with self.assertRaises(ValueError):
            self.check(" " * 20)

    def test_direct_oversized_input(self):
        with self.assertRaisesRegex(ValueError, "16,384"):
            self.check("a" * (LIMIT + 1))


if __name__ == "__main__":
    unittest.main()

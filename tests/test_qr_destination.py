import unittest

from scam_checker import check_message


WARNING = "Suspicious: QR destination mismatch."
EXPECTED = "Expected website: https://parking.example.invalid"


class QRDestinationTests(unittest.TestCase):
    def test_unrelated_and_lookalike_destinations(self):
        for host in ("pay.example.invalid", "parking.example.invalid.other.invalid"):
            with self.subTest(host=host):
                result = check_message(
                    f"Scan to pay for parking.\nQR destination: https://{host}/pay\n{EXPECTED}"
                )
                self.assertIn(WARNING, result)
                self.assertIn("official website", result)

    def test_matching_and_subdomain_destinations(self):
        for host in ("PARKING.example.invalid", "pay.parking.example.invalid"):
            with self.subTest(host=host):
                self.assertNotIn(WARNING, check_message(
                    f"QR destination: https://{host}/pay\n{EXPECTED}"
                ))

    def test_insufficient_or_malformed_input(self):
        for message in (
            "Scan the QR code to pay for parking.",
            "QR destination: https://pay.example.invalid/pay",
            "QR destination: https://[invalid\n" + EXPECTED,
        ):
            with self.subTest(message=message):
                self.assertNotIn(WARNING, check_message(message))

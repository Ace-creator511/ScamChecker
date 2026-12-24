import unittest

from scam_checker import check_message


CLAIM = "I accidentally overpaid you by $200 for the item."
WARNING = "Suspicious: marketplace overpayment request."


class MarketplaceOverpaymentTests(unittest.TestCase):
    def test_separate_refund_request(self):
        result = check_message(
            CLAIM + " Please send the difference back to me by bank transfer."
        )
        self.assertIn(WARNING, result)
        self.assertIn("official refund process", result)

    def test_routine_and_unrelated_messages(self):
        for message in (
            CLAIM + " Please refund the difference through the marketplace order page.",
            CLAIM + " Do not send the difference by bank transfer.",
            "Please send the difference by bank transfer.",
        ):
            with self.subTest(message=message):
                self.assertNotIn(WARNING, check_message(message))

    def test_field_trial_wording(self):
        cases = (
            (
                'I accidentally overpaid you by $85 for the desk. Please send the difference '
                'back to me via Zelle before pickup.',
                True,
            ),
            (
                'I accidentally overpaid you by $85 for the desk. Please refund the '
                'difference through the marketplace order page.',
                False,
            ),
            (
                'I accidentally overpaid you by $85 for the desk. Do not send the difference '
                'back via Zelle.',
                False,
            ),
        )
        for message, expected_warning in cases:
            with self.subTest(message=message):
                self.assertEqual(WARNING in check_message(message), expected_warning)

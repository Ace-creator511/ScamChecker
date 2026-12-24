import unittest

from scam_checker import check_message


WARNING = "Suspicious: invoice callback request."
CHARGE = "Invoice 1042: Your card was charged $489."
RENEWAL = "Invoice 1042: Your annual subscription renewed for $489."


class InvoiceRefundCallbackTests(unittest.TestCase):
    def test_unrecognized_charge_callback(self):
        result = check_message(
            CHARGE + " If you did not authorize this payment, "
            "call us immediately at 202-555-0142 to cancel it."
        )
        self.assertIn(WARNING, result)
        self.assertIn("a number you already trust", result)

    def test_renewal_refund_callback(self):
        self.assertIn(WARNING, check_message(
            RENEWAL + " To cancel or request a refund, call us at 202-555-0142."
        ))

    def test_routine_billing_and_independent_verification(self):
        cases = (
            RENEWAL + " For routine billing questions, call 202-555-0142.",
            CHARGE + " To request a refund, open the account portal.",
            CHARGE + " To cancel, do not call us at 202-555-0142.",
            "To request a refund, call us at 202-555-0142.",
        )
        for message in cases:
            with self.subTest(message=message):
                self.assertNotIn(WARNING, check_message(message))

    def test_field_trial_wording(self):
        cases = (
            (
                'Your annual cloud storage plan renewed for $379 overnight. To cancel the '
                'renewal and request a refund, call us at 202-555-0147 today.',
                True,
            ),
            (
                'Your annual cloud storage plan renewed for $379 overnight. View your receipt '
                'in the billing dashboard you normally use.',
                False,
            ),
            (
                'Your annual cloud storage plan renewed for $379 overnight. To cancel the '
                'renewal and request a refund, do not call us at 202-555-0147.',
                False,
            ),
        )
        for message, expected_warning in cases:
            with self.subTest(message=message):
                self.assertEqual(WARNING in check_message(message), expected_warning)

import unittest

from scam_checker import check_message


ALERT = (
    "Apple Pay Alert\n\n"
    "A $1,680.00 transaction at Example Fine Jewelry has been temporarily "
    "declined following a security review. An high-value final balance "
    "payment triggered an extra step-up check before clearing. Your custom "
    "order remains in queue without any settled charge. Contact your card "
    "issuer's dedicated concierge or fraud line to confirm limits.\n\n"
)
NUMBER = "+1(202)555-0142"


class PaymentCallbackContactTests(unittest.TestCase):
    def test_supplied_callback(self):
        message = ALERT + f"If this activity is unfamiliar, please contact us at {NUMBER} immediately."
        self.assertIn("callback", check_message(message).casefold())

    def test_independent_verification(self):
        message = ALERT + "If this activity is unfamiliar, check your banking app or call the number printed on your card."
        self.assertNotIn("callback", check_message(message).casefold())

    def test_negated_callback(self):
        message = ALERT + f"If this activity is unfamiliar, do not contact us at {NUMBER}."
        self.assertNotIn("callback", check_message(message).casefold())

    def test_unrelated_callback(self):
        message = ALERT + f"If this activity is unfamiliar, consult your bank. For an unrelated issue, contact us at {NUMBER}."
        self.assertNotIn("callback", check_message(message).casefold())

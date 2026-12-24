import unittest

from scam_checker import check_message


WARNING = "Unverified refinancing offer:"
DEBT = "I see your in repayment with another provider."
OFFER = "I can restructure with a Line of Credit at 1% per month."
PROMPT = "What amount would work?"


class RefinancingOfferTests(unittest.TestCase):
    def test_unsolicited_refinancing_pitch(self):
        message = f"Hi Alex, {DEBT[:-1]}, {OFFER} {PROMPT}"
        result = check_message(message)
        self.assertIn(WARNING, result)
        self.assertIn("independently sourced contact", result)

    def test_requested_quote_follow_up(self):
        message = (
            "Hi Alex, this is Example Lending following up on the line-of-credit "
            "quote you requested. Your rate estimate and fees are available in "
            "your existing account portal."
        )
        self.assertNotIn(WARNING, check_message(message))

    def test_each_signal_is_required(self):
        for message in (f"{DEBT} {OFFER}", f"{DEBT} {PROMPT}", f"{OFFER} {PROMPT}"):
            with self.subTest(message=message):
                self.assertNotIn(WARNING, check_message(message))

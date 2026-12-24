import unittest

from scam_checker import check_message


WARNING = "Unverified stock-tip promotion:"
FIRST_ALERT = (
    "Example sender: Buying opportunity alert: one promising stock trades near "
    "its lows, estimated rebound of 30%. Reply YES for the pick or STOP to opt out."
)
SECOND_ALERT = (
    "Example sender: Market nearing bottom? One promising stock trades near its "
    "lows with an estimated rebound of 30%. Reply YES to get it or STOP to opt out."
)


class StockTipPromotionTests(unittest.TestCase):
    def test_both_alert_variations(self):
        for message in (FIRST_ALERT, SECOND_ALERT):
            with self.subTest(message=message):
                result = check_message(message)
                self.assertIn(WARNING, result)
                self.assertIn("Verify the sender independently", result)

    def test_combined_alerts_warn_once(self):
        result = check_message(FIRST_ALERT + SECOND_ALERT)
        self.assertEqual(result.count(WARNING), 1)

    def test_watchlist_and_unrelated_replies_do_not_warn(self):
        cases = (
            "Watchlist alert: Example Stock (EXMP) rose 30% to $13.00.",
            "One promising stock has a projected gain of 30%. "
            "Check your watchlist. Reply YES to get help with your account.",
            "Reply YES for the pick or STOP to opt out.",
        )
        for message in cases:
            with self.subTest(message=message):
                self.assertNotIn(WARNING, check_message(message))

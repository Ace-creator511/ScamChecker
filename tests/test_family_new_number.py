import unittest

from scam_checker import check_message


WARNING = "Suspicious: possible family impersonation."


class FamilyNewNumberTests(unittest.TestCase):
    def test_new_number_with_money_request(self):
        for message in (
            "Hi Mum, this is my new number. Can you transfer $200 to me today?",
            "Hey Dad, I got a new phone number. Please send me some money.",
        ):
            with self.subTest(message=message):
                result = check_message(message)
                self.assertIn(WARNING, result)
                self.assertIn("usual number", result)

    def test_missing_signal_or_negated_request(self):
        for message in (
            "Hi Mom, this is my new number. Save it when you get a chance.",
            "Hi Mom, could you send me $20 for lunch?",
            "Hello, this is my new number. Could you send me $20?",
            "Hi Mum, this is my new number. Please do not send money.",
        ):
            with self.subTest(message=message):
                self.assertNotIn(WARNING, check_message(message))

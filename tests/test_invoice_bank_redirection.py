import unittest

from scam_checker import check_message


class InvoiceBankRedirectionTests(unittest.TestCase):
    def test_new_payment_destination(self):
        cases = (
            "Invoice 1042 is due Friday. Please send payment to our updated bank account.",
            "Pay invoice 1042 using our new bank details.",
            "Invoice 1042 is outstanding. Remit payment using the replacement payment instructions.",
        )
        for message in cases:
            with self.subTest(message=message):
                self.assertIn("invoice payment redirection scam", check_message(message))

    def test_no_redirection_request(self):
        cases = (
            "Invoice 1042 is due Friday. Pay through the existing vendor portal.",
            "Invoice 1042 is due Friday. Do not send payment to a new bank account.",
            "Invoice 1042 is due Friday. Verify any changes to bank details by phone.",
            "Please send payment to our updated bank account.",
            "Invoice 1042 is due Friday. Please send payment to our bank account.",
        )
        for message in cases:
            with self.subTest(message=message):
                self.assertNotIn("invoice payment redirection scam", check_message(message))

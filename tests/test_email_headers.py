import unittest

from scam_checker import check_email_headers


class EmailHeaderTests(unittest.TestCase):
    def test_legitimate_reply_service_is_explained_without_scam_verdict(self):
        result = check_email_headers(
            "From: Example Newsletter <updates@newsletter.example>\n"
            "Reply-To: Support <help@mailer.example>"
        )
        self.assertIn("different domain", result)
        self.assertIn("can do this legitimately", result)
        self.assertNotIn("scam", result.lower())
        self.assertNotIn("help@", result)

    def test_lookalike_domain_is_reported_without_trusting_display_name(self):
        result = check_email_headers(
            'From: "Example Bank" <alerts@bank.example>\n'
            'Reply-To: "Example Bank" <reply@bank-support.example>\n'
            'Authentication-Results: example; dmarc=pass'
        )
        self.assertIn("Reply-To address domain: bank-support.example", result)
        self.assertIn("verify it through a channel you already trust", result)
        self.assertIn("Display names are sender-supplied", result)
        self.assertNotIn("dmarc=pass", result)

    def test_body_text_is_not_parsed_as_a_header(self):
        result = check_email_headers(
            "From: Person <sender@example.org>\nSubject: Update\n\n"
            "Reply-To: <different@other.example>"
        )
        self.assertIn("Reply-To: Not present.", result)
        self.assertNotIn("other.example", result)

    def test_duplicate_and_multi_address_fields_are_ambiguous(self):
        for header in (
            "Reply-To: a@other.example\nReply-To: b@other.example",
            "Reply-To: a@other.example, b@other.example",
            "Reply-To: not-an-address",
        ):
            with self.subTest(header=header):
                result = check_email_headers("From: a@example.org\n" + header)
                self.assertIn("Reply-To: Could not identify a single valid address.", result)
                self.assertNotIn("normally go to the From address", result)

    def test_folded_header_and_same_domain_mailbox(self):
        result = check_email_headers(
            "From: Sender <a@Example.org>\nReply-To:\n\tTeam <team@example.org>"
        )
        self.assertIn("different mailbox on the same domain", result)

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

    def test_matching_return_path_reports_the_bounce_domain(self):
        result = check_email_headers(
            "From: Example Store <orders@store.example>\n"
            "Return-Path: <bounces@STORE.EXAMPLE>"
        )
        self.assertIn("Return-Path bounce domain: store.example", result)
        self.assertNotIn("Return-Path uses a different domain", result)
        self.assertNotIn("bounces@", result)

    def test_legitimate_mailing_service_can_handle_bounces(self):
        result = check_email_headers(
            "From: Example Newsletter <updates@newsletter.example>\n"
            "Return-Path: <bounces@mailer.example>"
        )
        self.assertIn("Return-Path bounce domain: mailer.example", result)
        self.assertIn("A legitimate mailing service can handle bounces", result)
        self.assertIn("replies normally go to the From address", result)

    def test_distinct_reply_and_bounce_domains_are_reported_separately(self):
        result = check_email_headers(
            "From: Example Bank <alerts@bank.example>\n"
            "Reply-To: <reply@bank-support.example>\n"
            "Return-Path: <bounces@bulk-mail.example>"
        )
        self.assertIn("Reply-To address domain: bank-support.example", result)
        self.assertIn("Return-Path bounce domain: bulk-mail.example", result)
        self.assertIn("Return-Path uses a different domain from From", result)
        self.assertIn("do not verify the sender", result)

    def test_empty_return_path_has_no_bounce_domain(self):
        result = check_email_headers("From: Notice <notice@example.org>\nReturn-Path: <>")
        self.assertIn("Empty bounce address", result)
        self.assertNotIn("Return-Path bounce domain:", result)

    def test_duplicate_or_invalid_return_path_is_ambiguous(self):
        for fields in (
            "Return-Path: <bounces@example.org>\nReturn-Path: <other@example.org>",
            "Return-Path: <not-an-address>",
            "Return-Path: <a@example.org>, <b@example.org>",
        ):
            with self.subTest(fields=fields):
                result = check_email_headers("From: Notice <notice@example.org>\n" + fields)
                self.assertIn("Could not identify a single valid bounce address", result)
                self.assertNotIn("Return-Path bounce domain:", result)

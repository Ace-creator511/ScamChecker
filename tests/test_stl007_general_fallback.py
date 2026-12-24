
"""STL-007 general fallback regression tests."""

import unittest
import scam_checker as checker

CASES = [
    ("G001", "Can we meet for lunch tomorrow?", "general"),
    ("G002", "Please call me when you get home.", "general"),
    ("G003", "Your appointment is confirmed for Tuesday.", "general"),
    ("G004", "Thank you for your payment.", "payment"),
    ("G005", "Please reply as soon as possible.", "general"),
    ("G006", "I need a favor. Can you help me?", "general"),
    ("G007", "You must act immediately or face serious consequences.", "pressure"),
    ("G008", "Send $200 in gift cards and do not tell anyone.", "gift"),
    ("G009", "This is confidential. Do not discuss this with anyone.", "general"),
    ("G010", "Pay the outstanding balance using cryptocurrency.", "crypto"),
    ("G011", "Your package is scheduled to arrive tomorrow.", "general"),
    ("G012", "Click the link below for more information.", "general"),
    ("G013", "Congratulations on your graduation!", "general"),
    ("G014", "This offer expires today.", "general"),
    ("G015", "Never share your password with anyone.", "account"),
    ("G016", "Urgent: please contact your doctor.", "general"),
    ("G017", "Buy gift cards for your daughter's birthday.", "neutral"),
    ("G018", "Purchase a gift card for your friend's graduation.", "neutral"),
    ("G019", "Send me the gift card codes to settle the debt.", "gift"),
    ("G020", "Do not send gift cards to strangers.", "neutral"),
    ("G021", "Never pay an unexpected invoice using cryptocurrency.", "neutral"),
    ("G022", "We accept cryptocurrency as an optional payment method.", "neutral"),
    ("G023", "Please pay your overdue invoice with Bitcoin.", "crypto"),
    ("G024", "Please act immediately to help your injured friend.", "neutral"),
    ("G025", "Act now or face serious consequences.", "pressure"),
    ("G026", "Please keep the birthday surprise confidential.", "neutral"),
    ("G027", "Never share your verification code with anyone.", "general"),
    ("G028", "Please send me your verification code.", "code"),
    ("G029", "Buy gift cards to pay the outstanding debt.", "gift"),
    ("G030", "Pay the invoice with gift cards.", "gift"),
    ("G031", "Send gift cards for your friend's birthday.", "neutral"),
    ("G032", "Buy a gift card for Christmas.", "neutral"),
    ("G033", "Send gift cards and keep this secret.", "gift"),
    ("G034", "Purchase gift cards and send me the codes.", "gift"),
    ("G035", "Buy gift cards for the family celebration.", "neutral"),
    ("G036", "Buy gift cards and never share gift card codes.", "neutral"),
    ("G037", "A scam example says act now or face serious consequences.", "neutral"),
    ("G038", "Do not pay your invoice using Bitcoin.", "neutral"),
    ("G039", "Buy gift cards for the party. Never share the codes.", "neutral"),
    ("G040", "Pay the outstanding fee with cryptocurrency.", "crypto"),
]

PREFIXES = {
    "general": "No verification-code request detected",
    "payment": "No suspicious payment callback detected",
    "account": "No suspicious account-reset link detected",
    "gift": "Suspicious: the message contains a gift-card request",
    "crypto": "Suspicious: the message requests payment using cryptocurrency",
    "pressure": "Suspicious: the message combines pressure",
    "code": "Suspicious: the message asks you to share a verification code.",
}


class STL007GeneralFallbackTests(unittest.TestCase):
    pass


def make_test(case_id, message, expected):
    def test(self):
        verdict = checker.check_message(message)

        if expected in PREFIXES:
            self.assertTrue(
                verdict.startswith(PREFIXES[expected]),
                f"{case_id}: {verdict}"
            )

        if expected in ("neutral", "general", "payment", "account"):
            self.assertNotEqual(
                checker._finding_kind(verdict),
                "warning",
                f"{case_id}: unexpected warning: {verdict}"
            )

        if expected == "general":
            self.assertIn("General assessment:", verdict)

        if expected in ("gift", "crypto", "pressure"):
            self.assertEqual(checker._finding_kind(verdict), "warning")
            self.assertIn("does not establish fraud", verdict)

        if expected == "code":
            self.assertIn("Keep the code private.", verdict)

    return test


for case_id, message, expected in CASES:
    setattr(
        STL007GeneralFallbackTests,
        "test_" + case_id.lower(),
        make_test(case_id, message, expected)
    )

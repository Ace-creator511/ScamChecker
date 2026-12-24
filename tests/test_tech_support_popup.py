import unittest

from scam_checker import check_message


WARNING = "Suspicious: tech-support callback alert."
INFECTION = "Security alert: your computer is infected."
CALLBACK = "Call technical support immediately at 202-555-0142."


class TechSupportPopupTests(unittest.TestCase):
    def test_infection_claim_with_urgent_callback(self):
        result = check_message(f"{INFECTION} {CALLBACK}")
        self.assertIn(WARNING, result)
        self.assertIn("official support channel", result)

    def test_routine_support_and_security_notices(self):
        cases = (
            "Maintenance is complete. Call technical support at 202-555-0142 if you need help.",
            f"{INFECTION} Open your security software and run a full scan.",
            f"{INFECTION} Do not call technical support immediately at 202-555-0142.",
            "Your support ticket is open. " + CALLBACK,
            f"{INFECTION} Call technical support immediately through your company directory.",
        )
        for message in cases:
            with self.subTest(message=message):
                self.assertNotIn(WARNING, check_message(message))

import unittest

from scam_checker import check_message


WARNING = "Suspicious: the message describes a delivery problem or redelivery fee"
FALLBACK = "General assessment: no clear scam pattern was identified"
REDELIVERY = (
    "Your package couldn’t be delivered. A $1.99 redelivery fee is due today. "
    "Confirm your address and enter your card details at delivery-update.example "
    "to avoid having your package returned."
)


class DeliveryCardWarningTests(unittest.TestCase):
    def test_redelivery_with_curly_apostrophe(self):
        self.assertIn(WARNING, check_message(REDELIVERY))

    def test_redelivery_with_straight_apostrophe(self):
        self.assertIn(WARNING, check_message(REDELIVERY.replace("’", "'")))

    def test_appointment_reminder_keeps_neutral_assessment(self):
        message = (
            "Hi Alex, confirming our appointment for Thursday at 10 a.m. "
            "at the usual office. If you need to reschedule, call the number "
            "you already have for us."
        )
        self.assertIn(FALLBACK, check_message(message))
        self.assertNotIn(WARNING, check_message(message))

    def test_tracking_link_alone_does_not_trigger_delivery_warning(self):
        message = "Your package could not be delivered. Track it at https://carrier.example/tracking."
        self.assertNotIn(WARNING, check_message(message))

    def test_safety_advice_does_not_trigger_delivery_warning(self):
        message = "A redelivery fee is due today. Never enter your card details at delivery-update.example."
        self.assertNotIn(WARNING, check_message(message))

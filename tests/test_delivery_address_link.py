import unittest

from scam_checker import check_message


WARNING = "Suspicious: delivery address update link."
NOTICE = "Your package could not be delivered."
LINK = "https://delivery.example.invalid/track"


class DeliveryAddressLinkTests(unittest.TestCase):
    def test_failed_delivery_with_linked_address_request(self):
        for message in (
            f"{NOTICE} Update your address at {LINK}.",
            f"{NOTICE} Please confirm your shipping address using this link.",
        ):
            with self.subTest(message=message):
                result = check_message(message)
                self.assertIn(WARNING, result)
                self.assertIn("official app or website", result)

    def test_routine_updates_and_unrelated_links(self):
        for message in (
            f"Your package is out for delivery. Track your shipment at {LINK}.",
            f"{NOTICE} Track your shipment at {LINK}.",
            f"{NOTICE} Do not update your address at {LINK}.",
            NOTICE + " Open the carrier's official app to update your address.",
        ):
            with self.subTest(message=message):
                self.assertNotIn(WARNING, check_message(message))

    def test_field_trial_wording(self):
        cases = (
            (
                'Your parcel could not be delivered because the apartment number is missing. '
                'Correct your shipping address here: https://parcel.example.invalid/update.',
                True,
            ),
            (
                'Your parcel could not be delivered because the apartment number is missing. '
                'Open the carrier’s official app to check your delivery options.',
                False,
            ),
            (
                'Your parcel could not be delivered because the apartment number is missing. '
                'Correct your shipping address in the official app.',
                False,
            ),
            (
                'Your parcel could not be delivered. Correct your shipping address here: open '
                'the official app.',
                False,
            ),
        )
        for message, expected_warning in cases:
            with self.subTest(message=message):
                self.assertEqual(WARNING in check_message(message), expected_warning)

import unittest

from scam_checker import check_message


WARNING = "combines same-day pay, a paid trial incentive"
OFFER = (
    "Flexible part-time gig as a Remote App Tester. Earn between "
    "$200–$500 daily, settled right away each day. No prior industry "
    "knowledge is expected. Collect a $15 reward at zero expense by "
    "giving the role thirty minutes of trial time. "
    "Text JOB to 2025550142 to reach out."
)


class RecruitmentTrialWarningTests(unittest.TestCase):
    def test_recruitment_message_with_all_three_signals(self):
        self.assertIn(WARNING, check_message(OFFER))

    def test_formatted_phone_number(self):
        message = OFFER.replace("2025550142", "(202) 555-0142")
        self.assertIn(WARNING, check_message(message))

    def test_weekly_pay_does_not_trigger_this_warning(self):
        message = OFFER.replace("settled right away each day", "paid weekly")
        self.assertNotIn(WARNING, check_message(message))

    def test_same_day_pay_and_sms_without_trial_reward(self):
        message = (
            "Part-time app tester contract. Paid same day. "
            "Text APPLY to (202) 555-0142 for an interview."
        )
        self.assertNotIn(WARNING, check_message(message))

    def test_official_application_without_sms(self):
        message = OFFER.replace(
            "Text JOB to 2025550142 to reach out.",
            "Apply through our official careers page.",
        )
        self.assertNotIn(WARNING, check_message(message))

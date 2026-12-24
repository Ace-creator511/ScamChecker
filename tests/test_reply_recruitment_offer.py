import unittest

from scam_checker import check_message


WARNING = "high-pay recruitment text"
PITCH = (
    "Hi.Example Staffing is now opening limited online openings. "
    "Make $200-$800 daily with flexible hours. Fully online - start quickly. "
    "30+ applicants only. Reply YES if you'd like to apply"
)


class ReplyRecruitmentOfferTests(unittest.TestCase):
    def test_vague_online_opening_with_high_daily_pay(self):
        result = check_message(PITCH)
        self.assertIn(WARNING, result)
        self.assertIn("official hiring channel", result)

    def test_recruiter_follow_up(self):
        message = (
            "Hi Alex, I’m following up on your application for the Help Desk "
            "Analyst contract, reference HD-1042. The role involves troubleshooting "
            "Windows issues and documenting support tickets. Reply YES if you’d "
            "like to schedule a screening call."
        )
        self.assertNotIn(WARNING, check_message(message))

    def test_reply_alone_and_detailed_posting(self):
        cases = (
            "Reply YES if you'd like to apply.",
            PITCH.replace("$200-$800", "$150"),
            PITCH.replace("Reply YES", "Do not reply YES"),
            PITCH + ". Duties: Test and certify accessibility for web applications.",
        )
        for message in cases:
            with self.subTest(message=message):
                self.assertNotIn(WARNING, check_message(message))


# Synthetic wording that preserves the pay, schedule, and callback cues.
SHORT_SCHEDULE_PITCH = (
    "Hello, this is Example Retail Recruiting. We reviewed your application "
    "for a remote role updating vendor listings.\n\n"
    "The position offers a four-day weekly schedule and a daily working "
    "period of 60–90 minutes.\n\n"
    "Compensation includes $200–$600 in daily earnings and a $6,000 monthly base salary.\n\n"
    "Text “Job Details” to 202-555-0147 to request extended information."
)


class ShortScheduleRecruitmentTests(unittest.TestCase):
    def test_high_pay_short_schedule_and_text_callback(self):
        result = check_message(SHORT_SCHEDULE_PITCH)
        self.assertIn("Likely job scam:", result)
        for evidence in ("short schedule", "daily earnings", "monthly base salary",
                         "another contact channel", "official hiring channel"):
            self.assertIn(evidence, result)

    def test_legitimate_recruiting_and_missing_warning_signs(self):
        for message in (
            "Thanks for applying for inventory clerk, requisition 812. "
            "The role pays $19 an hour and involves counting warehouse stock. "
            "Log in to the careers portal where you applied to choose an interview slot.",
            SHORT_SCHEDULE_PITCH.replace("$200–$600", "$50–$100"),
            SHORT_SCHEDULE_PITCH.replace("60–90 minutes", "360–480 minutes"),
            SHORT_SCHEDULE_PITCH.replace("Text “Job Details”", "Do not text “Job Details”"),
            SHORT_SCHEDULE_PITCH.replace(
                "Text “Job Details” to 202-555-0147 to request extended information.",
                "Open the careers portal where you applied for details.",
            ),
        ):
            with self.subTest(message=message):
                self.assertNotIn("Likely job scam:", check_message(message))

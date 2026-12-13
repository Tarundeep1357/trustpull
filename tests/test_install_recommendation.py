import unittest

import server


class InstallRecommendationTests(unittest.TestCase):
    def test_high_attention_finding_says_no_and_explains_why(self):
        result = server.recommend_install({"high": 1, "review": 0}, False, "complete")
        self.assertEqual(result["decision"], "no")
        self.assertIn("hold off", result["title"])
        self.assertIn("1 high-attention", result["reason"])

    def test_actionable_review_signal_requires_review_not_a_clean_yes(self):
        result = server.recommend_install({"high": 0, "review": 2}, False, "complete")
        self.assertEqual(result["decision"], "review")
        self.assertIn("REVIEW", result["title"])

    def test_incomplete_coverage_cannot_return_yes(self):
        result = server.recommend_install({"high": 0, "review": 0}, True, "complete")
        self.assertEqual(result["decision"], "incomplete")
        self.assertIn("CAN’T DECIDE", result["title"])

    def test_capped_advisory_scan_cannot_return_yes(self):
        result = server.recommend_install({"high": 0, "review": 0}, False, "limited")
        self.assertEqual(result["decision"], "incomplete")
        self.assertIn("CAN’T DECIDE", result["title"])

    def test_clean_supported_scan_returns_cautious_yes_not_safety_claim(self):
        result = server.recommend_install({"high": 0, "review": 0}, False, "not_available")
        self.assertEqual(result["decision"], "yes")
        self.assertIn("with caution", result["title"])
        self.assertIn("not proof", result["reason"])


if __name__ == "__main__":
    unittest.main()

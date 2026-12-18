import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from log_analyzer import find_attackers, parse_log  # noqa: E402

SAMPLE = os.path.join(os.path.dirname(__file__), "..", "samples", "auth.log")


class LogAnalyzerTest(unittest.TestCase):
    def setUp(self):
        with open(SAMPLE) as f:
            self.failed, self.accepted = parse_log(f, 2026)

    def test_parses_all_lines(self):
        self.assertEqual(len(self.failed), 15)
        self.assertEqual(len(self.accepted), 3)

    def test_invalid_user_name_is_captured(self):
        self.assertIn(("203.0.113.45", "oracle"), {(ip, u) for _, ip, u in self.failed})

    def test_burst_is_flagged(self):
        flagged = find_attackers(self.failed, threshold=5, window_minutes=10)
        self.assertIn("203.0.113.45", flagged)
        self.assertEqual(flagged["203.0.113.45"]["failures"], 8)

    def test_slow_attempts_are_not_flagged(self):
        # 198.51.100.7 fails 6 times, but 4 minutes apart, so never 5 in 10 minutes.
        flagged = find_attackers(self.failed, threshold=5, window_minutes=10)
        self.assertNotIn("198.51.100.7", flagged)
        # With a wider window it is caught.
        flagged = find_attackers(self.failed, threshold=5, window_minutes=30)
        self.assertIn("198.51.100.7", flagged)

    def test_single_typo_is_ignored(self):
        flagged = find_attackers(self.failed, threshold=5, window_minutes=10)
        self.assertNotIn("192.168.1.20", flagged)


if __name__ == "__main__":
    unittest.main()

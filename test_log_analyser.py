
import unittest

from log_analyser import (
    get_failed_logins,
    group_failed_logins,
    detect_failed_logins,
    search_logs
)


class TestSecurityLogAnalyser(unittest.TestCase):

    def make_record(self, timestamp, username="admin",
                    ip_address="192.0.2.10", status="FAILED"):
        """Create a sample login record for testing."""
        return {
            "timestamp": timestamp,
            "username": username,
            "ip_address": ip_address,
            "status": status
        }

    def test_filter_failed_logins(self):
        records = [
            self.make_record("2026-11-11 10:00:00"),
            self.make_record("2026-11-11 10:01:00", status="SUCCESS")
        ]

        result = get_failed_logins(records)

        self.assertEqual(len(result), 1)

    def test_group_by_username_and_ip(self):
        records = [
            self.make_record("2026-11-11 10:00:00"),
            self.make_record("2026-11-11 10:01:00"),
            self.make_record(
                "2026-11-11 10:02:00",
                username="alice"
            )
        ]

        groups = group_failed_logins(records)

        self.assertEqual(len(groups), 2)
        self.assertEqual(
            len(groups[("admin", "192.0.2.10")]), 2
        )

    def test_warning_threshold(self):
        records = [
            self.make_record(f"2026-11-11 10:0{i}:00")
            for i in range(3)
        ]

        alerts = detect_failed_logins(records)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["level"], "WARNING")
        self.assertEqual(alerts[0]["attempts"], 3)

    def test_urgent_threshold(self):
        records = [
            self.make_record(f"2026-11-11 10:0{i}:00")
            for i in range(5)
        ]

        alerts = detect_failed_logins(records)

        self.assertTrue(
            any(alert["level"] == "URGENT" for alert in alerts)
        )

    def test_no_alert_below_threshold(self):
        records = [
            self.make_record("2026-11-11 10:00:00"),
            self.make_record("2026-11-11 10:01:00")
        ]

        alerts = detect_failed_logins(records)

        self.assertEqual(len(alerts), 0)

    def test_five_minute_boundary(self):
        records = [
            self.make_record("2026-11-11 10:00:00"),
            self.make_record("2026-11-11 10:05:00"),
            self.make_record("2026-11-11 10:05:00")
        ]

        alerts = detect_failed_logins(records)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["attempts"], 3)

    def test_duplicates_are_counted(self):
        record = self.make_record("2026-11-11 10:00:00")
        records = [record.copy() for _ in range(5)]

        alerts = detect_failed_logins(records)

        self.assertTrue(
            any(alert["attempts"] == 5 for alert in alerts)
        )

    def test_search_by_username(self):
        records = [
            self.make_record("2026-11-11 10:00:00"),
            self.make_record(
                "2026-11-11 10:01:00",
                username="alice"
            )
        ]

        results = search_logs(records, username="admin")

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["username"], "admin")


if __name__ == "__main__":
    unittest.main()

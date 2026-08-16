import threading
import unittest

from main import EventLog


class EventLogTest(unittest.TestCase):
    def test_append_assigns_monotonic_ids(self) -> None:
        log = EventLog(max_size=10)
        first = log.append({"message": "one"})
        second = log.append({"message": "two"})
        self.assertEqual(first["id"], 1)
        self.assertEqual(second["id"], 2)
        self.assertEqual(first["message"], "one")

    def test_list_since_returns_entries_after_id_oldest_first(self) -> None:
        log = EventLog(max_size=10)
        log.append({"message": "one"})
        log.append({"message": "two"})
        log.append({"message": "three"})
        events, latest_id, size = log.list_since(after=1, limit=200)
        self.assertEqual([event["message"] for event in events], ["two", "three"])
        self.assertEqual(latest_id, 3)
        self.assertEqual(size, 3)

    def test_initial_load_returns_most_recent_limited_window(self) -> None:
        log = EventLog(max_size=10)
        for idx in range(1, 6):
            log.append({"message": f"m{idx}"})
        events, latest_id, size = log.list_since(after=0, limit=2)
        self.assertEqual([event["message"] for event in events], ["m4", "m5"])
        self.assertEqual(latest_id, 5)
        self.assertEqual(size, 5)

    def test_wraps_when_over_max_size_and_keeps_monotonic_ids(self) -> None:
        log = EventLog(max_size=2)
        log.append({"message": "one"})
        log.append({"message": "two"})
        log.append({"message": "three"})
        events, latest_id, size = log.list_since(after=0, limit=200)
        self.assertEqual([event["message"] for event in events], ["two", "three"])
        self.assertEqual([event["id"] for event in events], [2, 3])
        self.assertEqual(latest_id, 3)
        self.assertEqual(size, 2)

    def test_empty_log_reports_latest_id_zero(self) -> None:
        log = EventLog(max_size=5)
        events, latest_id, size = log.list_since(after=0, limit=10)
        self.assertEqual(events, [])
        self.assertEqual(latest_id, 0)
        self.assertEqual(size, 0)

    def test_concurrent_appends_have_unique_ids(self) -> None:
        log = EventLog(max_size=200)
        errors: list[BaseException] = []

        def worker() -> None:
            try:
                for idx in range(50):
                    log.append({"message": str(idx)})
            except BaseException as exc:  # pragma: no cover - surfaced below
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        self.assertEqual(errors, [])
        events, latest_id, size = log.list_since(after=0, limit=500)
        ids = [event["id"] for event in events]
        self.assertEqual(len(ids), 200)
        self.assertEqual(len(set(ids)), 200)
        self.assertEqual(latest_id, 200)
        self.assertEqual(size, 200)

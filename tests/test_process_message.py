import os
import tempfile
import unittest
from unittest import mock

from main import EventBridge


class ProcessMessageTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.env = {
            "CONFIG_FILE": os.path.join(self.tmp.name, "config.json"),
            "MATCH_PATTERNS": "unauthorized",
            "WEBHOOK_URL": "http://127.0.0.1:9/webhook",
            "DEDUPE_TTL_SECONDS": "120",
            "QUEUE_MAX_SIZE": "10",
            "EVENT_LOG_SIZE": "50",
            "WEB_UI_PASSWORD": "",
        }
        self._env_patch = mock.patch.dict(os.environ, self.env, clear=False)
        self._env_patch.start()
        self.app = EventBridge()

    def tearDown(self) -> None:
        self._env_patch.stop()
        self.tmp.cleanup()

    def _events(self):
        events, _, _ = self.app.event_log.list_since(after=0, limit=200)
        return events

    def test_unmatched_message_is_logged(self) -> None:
        self.app.process_message("kernel: harmless notice", "10.0.0.8")
        events = self._events()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["disposition"], "unmatched")
        self.assertIsNone(events[0]["matched_rule"])
        self.assertEqual(events[0]["sender_ip"], "10.0.0.8")
        self.assertEqual(events[0]["message"], "kernel: harmless notice")
        self.assertEqual(self.app.queue.qsize(), 0)

    def test_matched_message_is_queued_and_logged(self) -> None:
        self.app.process_message("unauthorized login from test", "10.0.0.9")
        events = self._events()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["disposition"], "queued")
        self.assertEqual(events[0]["matched_rule"]["pattern"], "unauthorized")
        self.assertEqual(self.app.queue.qsize(), 1)

    def test_matched_without_webhook_is_logged_as_no_webhook(self) -> None:
        self.app.config.update({"webhook_url": ""})
        self.app.process_message("unauthorized login from test", "10.0.0.9")
        events = self._events()
        self.assertEqual(events[0]["disposition"], "no_webhook")
        self.assertEqual(self.app.queue.qsize(), 0)

    def test_duplicate_matched_message_is_deduped(self) -> None:
        self.app.process_message("unauthorized login from test", "10.0.0.9")
        self.app.process_message("unauthorized login from test", "10.0.0.9")
        events = self._events()
        self.assertEqual([event["disposition"] for event in events], ["queued", "deduped"])
        self.assertEqual(self.app.queue.qsize(), 1)

    def test_queue_full_is_logged_as_dropped(self) -> None:
        self.app.queue.maxsize = 1
        self.app.process_message("unauthorized one", "10.0.0.9")
        self.app.process_message("unauthorized two", "10.0.0.8")
        events = self._events()
        self.assertEqual([event["disposition"] for event in events], ["queued", "dropped"])

    def test_empty_message_is_ignored(self) -> None:
        self.app.process_message("", "10.0.0.9")
        events, latest_id, size = self.app.event_log.list_since(after=0, limit=200)
        self.assertEqual(events, [])
        self.assertEqual(latest_id, 0)
        self.assertEqual(size, 0)

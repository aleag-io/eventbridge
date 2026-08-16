import json
import os
import re
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from unittest import mock
from urllib import error, request

from main import AdminHandler, EventBridge


class RegexApiTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        env = {
            "CONFIG_FILE": os.path.join(self.tmp.name, "config.json"),
            "MATCH_PATTERNS": "unauthorized",
            "WEBHOOK_URL": "http://127.0.0.1:9/webhook",
            "WEB_UI_PASSWORD": "",
            "EVENT_LOG_SIZE": "50",
        }
        self._env_patch = mock.patch.dict(os.environ, env, clear=False)
        self._env_patch.start()
        self.app = EventBridge()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), AdminHandler)
        self.server.app = self.app
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        host, port = self.server.server_address[:2]
        self.base = f"http://{host}:{port}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._env_patch.stop()
        self.tmp.cleanup()

    def _json(self, method: str, path: str, payload: dict | None = None) -> tuple[int, dict]:
        data = None if payload is None else json.dumps(payload).encode("utf-8")
        req = request.Request(
            self.base + path,
            data=data,
            method=method,
            headers={"Content-Type": "application/json"} if payload is not None else {},
        )
        try:
            with request.urlopen(req, timeout=5) as resp:
                return resp.getcode(), json.loads(resp.read().decode("utf-8"))
        except error.HTTPError as exc:
            body = exc.read().decode("utf-8")
            return exc.code, json.loads(body) if body else {}

    def test_get_events_returns_logged_messages_oldest_first(self) -> None:
        self.app.process_message("harmless", "10.0.0.1")
        self.app.process_message("unauthorized login", "10.0.0.2")
        status, body = self._json("GET", "/api/events?after=0&limit=200")
        self.assertEqual(status, 200)
        self.assertEqual(body["latest_id"], 2)
        self.assertEqual(body["size"], 2)
        self.assertEqual([event["message"] for event in body["events"]], ["harmless", "unauthorized login"])
        self.assertEqual(body["events"][0]["disposition"], "unmatched")
        self.assertEqual(body["events"][1]["disposition"], "queued")

    def test_get_events_after_cursor_returns_only_newer(self) -> None:
        self.app.process_message("one", "10.0.0.1")
        self.app.process_message("two", "10.0.0.1")
        self.app.process_message("three", "10.0.0.1")
        status, body = self._json("GET", "/api/events?after=1&limit=200")
        self.assertEqual(status, 200)
        self.assertEqual([event["message"] for event in body["events"]], ["two", "three"])

    def test_escape_uses_python_re_escape(self) -> None:
        text = "unauthorized login from 10.0.0.1"
        status, body = self._json("POST", "/api/regex/escape", {"text": text})
        self.assertEqual(status, 200)
        self.assertEqual(body["pattern"], re.escape(text))

    def test_preview_matches_same_messages_as_live_rules(self) -> None:
        self.app.process_message("ssh unauthorized login from 10.0.0.1", "1.1.1.1")
        self.app.process_message("kernel: harmless", "1.1.1.1")
        self.app.process_message("UNAUTHORIZED access", "1.1.1.1")
        status, body = self._json("POST", "/api/regex/preview", {"pattern": "unauthorized"})
        self.assertEqual(status, 200)
        self.assertTrue(body["valid"])
        self.assertIsNone(body["error"])
        self.assertEqual(body["match_count"], 2)
        events, _, _ = self.app.event_log.list_since(after=0, limit=200)
        expected = [event["id"] for event in events if self.app.config.match_rule(event["message"])]
        self.assertEqual(body["event_ids"], expected)

    def test_preview_invalid_pattern_returns_valid_false(self) -> None:
        status, body = self._json("POST", "/api/regex/preview", {"pattern": "("})
        self.assertEqual(status, 200)
        self.assertFalse(body["valid"])
        self.assertTrue(body["error"])
        self.assertEqual(body["match_count"], 0)
        self.assertEqual(body["event_ids"], [])

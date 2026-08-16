import os
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from unittest import mock
from urllib import request

from main import AdminHandler, EventBridge


class AdminUiTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        env = {
            "CONFIG_FILE": os.path.join(self.tmp.name, "config.json"),
            "WEB_UI_PASSWORD": "",
        }
        self._env_patch = mock.patch.dict(os.environ, env, clear=False)
        self._env_patch.start()
        self.app = EventBridge()

    def tearDown(self) -> None:
        self._env_patch.stop()
        self.tmp.cleanup()

    def test_render_ui_includes_events_and_regex_controls(self) -> None:
        html = self.app.render_ui()
        self.assertIn('id="eventsBody"', html)
        self.assertIn('id="draftPattern"', html)
        self.assertIn('id="useSelection"', html)
        self.assertIn('id="addAsRule"', html)
        self.assertNotIn(":root {{", html)
        self.assertIn(":root {", html)

    def test_homepage_serves_events_panel(self) -> None:
        server = ThreadingHTTPServer(("127.0.0.1", 0), AdminHandler)
        server.app = self.app
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            host, port = server.server_address[:2]
            with request.urlopen(f"http://{host}:{port}/", timeout=5) as resp:
                html = resp.read().decode("utf-8")
                self.assertEqual(resp.getcode(), 200)
                self.assertIn("Received Events", html)
                self.assertIn("Use selection as regex", html)
        finally:
            server.shutdown()
            server.server_close()

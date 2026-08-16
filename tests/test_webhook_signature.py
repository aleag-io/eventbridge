import hashlib
import hmac
import unittest

from main import webhook_signature


class WebhookSignatureTest(unittest.TestCase):
    def test_matches_the_sre_agent_scheme(self) -> None:
        body = b'{"event_type":"syslog.match"}'
        secret = "eventbridge-dev-secret"
        expected = "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
        self.assertEqual(webhook_signature(secret, body), expected)

    def test_different_body_produces_a_different_signature(self) -> None:
        secret = "eventbridge-dev-secret"
        self.assertNotEqual(
            webhook_signature(secret, b'{"message":"one"}'),
            webhook_signature(secret, b'{"message":"two"}'),
        )

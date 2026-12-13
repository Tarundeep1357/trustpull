import json
import os
import unittest
from unittest.mock import patch

import server


class FakeResponse:
    def __init__(self, payload):
        self.payload = json.dumps(payload).encode()

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self, _limit):
        return self.payload


class SharedRateLimitTests(unittest.TestCase):
    def test_hosted_limiter_fails_closed_without_upstash(self):
        with patch.dict(os.environ, {"VERCEL": "1"}, clear=True):
            with self.assertRaises(server.ScanError) as raised:
                server.limited("203.0.113.4")
        self.assertEqual(raised.exception.status, 503)

    @patch("server.urllib.request.urlopen")
    def test_shared_limiter_uses_short_lived_hashed_key(self, urlopen):
        urlopen.return_value = FakeResponse({"result": 1, "error": None})
        with patch.dict(os.environ, {
            "VERCEL": "1",
            "UPSTASH_REDIS_REST_URL": "https://example.upstash.io",
            "UPSTASH_REDIS_REST_TOKEN": "test-token",
        }, clear=True):
            with patch.object(server, "SCAN_LIMIT_PER_MINUTE", 2):
                self.assertTrue(server.limited("203.0.113.4"))
        request = urlopen.call_args.args[0]
        command = json.loads(request.data)
        self.assertEqual(command[0], "EVAL")
        self.assertNotIn("203.0.113.4", command[3])
        self.assertEqual(request.get_header("Authorization"), "Bearer test-token")

    @patch("server.urllib.request.urlopen")
    def test_shared_limiter_rejects_request_after_threshold(self, urlopen):
        urlopen.return_value = FakeResponse({"result": 3, "error": None})
        with patch.dict(os.environ, {
            "UPSTASH_REDIS_REST_URL": "https://example.upstash.io",
            "UPSTASH_REDIS_REST_TOKEN": "test-token",
        }, clear=True):
            with patch.object(server, "SCAN_LIMIT_PER_MINUTE", 2):
                self.assertFalse(server.limited("203.0.113.4"))


if __name__ == "__main__":
    unittest.main()

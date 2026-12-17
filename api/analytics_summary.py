"""Owner-only aggregate reporting API for the separately hosted analytics portal."""
from __future__ import annotations

import server
import usage_analytics
from vercel_api import VercelHandler


class handler(VercelHandler):
    def do_GET(self):
        try:
            token = self.headers.get("Authorization", "")
            if not token.startswith("Bearer "):
                raise server.ScanError("Sign in with the owner account to continue.", 401)
            payload = usage_analytics.summary(token[7:].strip(), usage_analytics.parse_days(self.path))
            self.send_json(200, payload)
        except Exception as exc:
            self.handle_failure(exc)

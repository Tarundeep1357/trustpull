"""Authenticated, scoped deletion for opted-in analytics records."""
from __future__ import annotations

import json
import os
import uuid

import server
import usage_analytics
from vercel_api import VercelHandler


class handler(VercelHandler):
    def do_POST(self):
        try:
            expected = os.environ.get("TRUSTPULL_PUBLIC_SITE_ORIGIN", "").strip().rstrip("/")
            origin = self.headers.get("Origin", "").rstrip("/")
            if expected and origin != expected:
                raise server.ScanError("Origin is not allowed.", 403)
            if os.environ.get("VERCEL") == "1" and not expected:
                raise server.ScanError("Analytics deletion is not configured.", 503)
            address = self.headers.get("x-real-ip", "").strip() if os.environ.get("VERCEL") == "1" else self.client_address[0]
            if not address or not server.analytics_limited(address):
                raise server.ScanError("Analytics deletion is temporarily unavailable. Opt-out is still active in this browser.", 503)
            payload = json.loads(self.read_body(1_024))
            if not isinstance(payload, dict):
                raise server.ScanError("Expected a JSON object.")
            usage_analytics.delete_events(payload, usage_analytics.access_token(self.headers.get("Authorization", "")))
            self.send_json(200, {"deleted": True})
        except Exception as exc:
            self.handle_failure(exc)

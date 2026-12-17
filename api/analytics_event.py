"""Opt-in, low-data analytics ingestion for TrustPull's early-access beta."""
from __future__ import annotations

import json
import os

import server
import usage_analytics
from vercel_api import VercelHandler


class handler(VercelHandler):
    def do_POST(self):
        origin = self.headers.get("Origin", "").rstrip("/")
        expected = os.environ.get("TRUSTPULL_PUBLIC_SITE_ORIGIN", "").strip().rstrip("/")
        if expected and origin != expected:
            return self.send_json(403, {"error": "Origin is not allowed."})
        if os.environ.get("VERCEL") == "1" and not expected:
            return self.send_json(503, {"error": "Analytics consent collection is not configured."})
        try:
            address = self.headers.get("x-real-ip", "").strip() if os.environ.get("VERCEL") == "1" else self.client_address[0]
            if not address or not server.analytics_limited(address):
                raise server.ScanError("Optional analytics is temporarily unavailable. The scan itself is unaffected.", 503)
            payload = json.loads(self.read_body(2_048))
            if not isinstance(payload, dict):
                raise server.ScanError("Expected a JSON object.")
            usage_analytics.record_event(payload, usage_analytics.access_token(self.headers.get("Authorization", "")))
            self.send_json(202, {"accepted": True})
        except Exception as exc:
            self.handle_failure(exc)

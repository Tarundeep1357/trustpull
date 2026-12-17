"""Authenticated, scoped deletion for opted-in analytics records."""
from __future__ import annotations

import hashlib
import json
import os
import uuid

import server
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
            try:
                visitor_id = str(uuid.UUID(str(payload.get("visitor_id", ""))))
            except ValueError as exc:
                raise server.ScanError("Invalid browser identifier.") from exc
            visitor_hash = hashlib.sha256(visitor_id.encode("ascii")).hexdigest()
            server.analytics_service_request(
                "DELETE",
                f"rest/v1/trustpull_usage_events?visitor_hash=eq.{visitor_hash}",
                extra_headers={"Prefer": "return=minimal"},
            )
            token = self.headers.get("Authorization", "")
            if token.startswith("Bearer "):
                user = server.analytics_auth_user(token[7:].strip())
                actor_id = str(uuid.UUID(str(user["id"])))
                server.analytics_service_request(
                    "DELETE",
                    f"rest/v1/trustpull_usage_events?actor_id=eq.{actor_id}",
                    extra_headers={"Prefer": "return=minimal"},
                )
            self.send_json(200, {"deleted": True})
        except Exception as exc:
            self.handle_failure(exc)

"""Opt-in, low-data analytics ingestion for TrustPull's early-access beta."""
from __future__ import annotations

import hashlib
import json
import os
import re
import uuid

import server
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
            try:
                event_id = str(uuid.UUID(str(payload.get("event_id", ""))))
                visitor_id = str(uuid.UUID(str(payload.get("visitor_id", ""))))
            except ValueError as exc:
                raise server.ScanError("Invalid analytics event identifiers.") from exc
            event_type = str(payload.get("event_type", ""))
            if event_type not in {"page_view", "login", "scan_completed"}:
                raise server.ScanError("Unsupported analytics event.")

            user = None
            auth_header = self.headers.get("Authorization", "")
            if auth_header.startswith("Bearer "):
                user = server.analytics_auth_user(auth_header[7:].strip())
            if event_type == "login" and not user:
                raise server.ScanError("A verified sign-in is required for this event.", 401)

            name = ""
            actor_id = None
            if user:
                actor_id = str(uuid.UUID(str(user["id"])))
                metadata = user.get("user_metadata") or {}
                if not isinstance(metadata, dict):
                    metadata = {}
                name = str(metadata.get("full_name") or metadata.get("name") or "").strip()
                name = re.sub(r"[\x00-\x1f\x7f]", "", name)[:80] or None

            # Browser-generated random IDs are one-way hashed before storage.
            visitor_hash = hashlib.sha256(visitor_id.encode("ascii")).hexdigest()
            row = {
                "event_id": event_id,
                "event_type": event_type,
                "actor_id": actor_id,
                "display_name": name,
                "visitor_hash": visitor_hash,
            }
            server.analytics_service_request(
                "POST",
                "rest/v1/trustpull_usage_events?on_conflict=event_id",
                row,
                {"Prefer": "resolution=ignore-duplicates,return=minimal"},
            )
            self.send_json(202, {"accepted": True})
        except Exception as exc:
            self.handle_failure(exc)

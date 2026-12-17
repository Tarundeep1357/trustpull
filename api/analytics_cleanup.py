"""Daily retention cleanup; Vercel Cron authenticates using CRON_SECRET."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hmac
import os
from urllib.parse import quote

import server
from vercel_api import VercelHandler


class handler(VercelHandler):
    def do_GET(self):
        secret = os.environ.get("CRON_SECRET", "")
        supplied = self.headers.get("Authorization", "")
        if not secret or not hmac.compare_digest(supplied, f"Bearer {secret}"):
            return self.send_json(401, {"error": "Unauthorized."})
        try:
            event_cutoff = (datetime.now(timezone.utc) - timedelta(days=90)).isoformat(timespec="seconds").replace("+00:00", "Z")
            daily_cutoff = (datetime.now(timezone.utc).date() - timedelta(days=364)).isoformat()
            server.analytics_service_request(
                "DELETE",
                f"rest/v1/trustpull_usage_events?occurred_at=lt.{quote(event_cutoff, safe='')}",
                extra_headers={"Prefer": "return=minimal"},
            )
            server.analytics_service_request(
                "DELETE",
                f"rest/v1/trustpull_usage_daily?day=lt.{daily_cutoff}",
                extra_headers={"Prefer": "return=minimal"},
            )
            self.send_json(200, {"cleaned": True, "retention_days": 90, "aggregate_days": 365})
        except Exception as exc:
            self.handle_failure(exc)

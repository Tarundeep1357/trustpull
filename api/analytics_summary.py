"""Owner-only aggregate reporting API for the separately hosted analytics portal."""
from __future__ import annotations

from urllib.parse import parse_qs, urlsplit

import server
from vercel_api import VercelHandler


class handler(VercelHandler):
    def do_GET(self):
        try:
            token = self.headers.get("Authorization", "")
            if not token.startswith("Bearer "):
                raise server.ScanError("Sign in with the owner account to continue.", 401)
            user = server.analytics_auth_user(token[7:].strip())
            if not server.analytics_owner(user):
                raise server.ScanError("This account is not authorized to view TrustPull analytics.", 403)
            query = parse_qs(urlsplit(self.path).query)
            try:
                days = max(1, min(365, int(query.get("days", ["90"])[0])))
            except ValueError as exc:
                raise server.ScanError("Choose a supported reporting period.") from exc
            payload = server.analytics_service_request("POST", "rest/v1/rpc/trustpull_analytics_summary", {"p_days": days})
            self.send_json(200, payload)
        except Exception as exc:
            self.handle_failure(exc)

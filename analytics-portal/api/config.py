"""Portal's public runtime configuration. No privileged key is returned here."""
from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlsplit


class handler(BaseHTTPRequestHandler):
    def do_GET(self):
        supabase_url = os.environ.get("SUPABASE_URL", "").strip().rstrip("/")
        anon_key = os.environ.get("SUPABASE_ANON_KEY", "").strip()
        analytics_api = os.environ.get("TRUSTPULL_ANALYTICS_API_URL", "").strip().rstrip("/")
        try:
            parsed = urlsplit(supabase_url)
            valid_url = parsed.scheme == "https" and bool(parsed.hostname) and not parsed.username and not parsed.password and not parsed.query and not parsed.fragment
            api = urlsplit(analytics_api)
            valid_api = api.scheme == "https" and bool(api.hostname) and not api.username and not api.password and not api.query and not api.fragment and api.path in {"", "/"}
        except ValueError:
            valid_url = valid_api = False
        key_looks_public = anon_key.startswith("sb_publishable_")
        if not key_looks_public:
            try:
                import base64
                claims = json.loads(base64.urlsafe_b64decode(anon_key.split(".")[1] + "==="))
                key_looks_public = claims.get("role") == "anon"
            except Exception:
                key_looks_public = False
        payload = {
            "supabaseUrl": supabase_url if valid_url and key_looks_public else "",
            "supabaseAnonKey": anon_key if valid_url and key_looks_public else "",
            "analyticsApiUrl": analytics_api if valid_api else "",
        }
        body = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

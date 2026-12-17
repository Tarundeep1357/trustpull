"""Small adapters that expose the existing scanner through Vercel Functions."""
from __future__ import annotations

import json
import logging
import os
from http.server import BaseHTTPRequestHandler

import server

LOG = logging.getLogger(__name__)
VERCEL_ZIP_BODY_LIMIT = 4 * 1024 * 1024 + 64 * 1024


class VercelHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        LOG.info("%s - %s", self.address_string(), format % args)

    def end_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        allowed = os.environ.get("TRUSTPULL_ANALYTICS_PORTAL_ORIGIN", "").strip().rstrip("/")
        origin = self.headers.get("Origin", "").strip().rstrip("/")
        if self.path.startswith("/api/analytics_summary") and allowed and origin == allowed:
            self.send_header("Access-Control-Allow-Origin", allowed)
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type")
            self.send_header("Access-Control-Max-Age", "600")
            self.send_header("Vary", "Origin")
        super().end_headers()

    def do_OPTIONS(self):
        allowed = os.environ.get("TRUSTPULL_ANALYTICS_PORTAL_ORIGIN", "").strip().rstrip("/")
        origin = self.headers.get("Origin", "").strip().rstrip("/")
        if not self.path.startswith("/api/analytics_summary") or not allowed or origin != allowed:
            return self.send_json(403, {"error": "Origin is not allowed."})
        self.send_response(204)
        self.end_headers()

    def send_json(self, status: int, payload: dict):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def read_body(self, max_bytes: int) -> bytes:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError as exc:
            raise server.ScanError("Invalid request size.", 413) from exc
        if length < 1 or length > max_bytes:
            raise server.ScanError("Invalid request size.", 413)
        body = self.rfile.read(length)
        if len(body) != length:
            raise server.ScanError("Request body was incomplete.", 400)
        return body

    def check_rate_limit(self) -> bool:
        # Vercel supplies x-real-ip from its trusted edge. Do not trust an
        # arbitrary leftmost x-forwarded-for value from a public request.
        if os.environ.get("VERCEL") == "1":
            ip = self.headers.get("x-real-ip", "").strip()
            if not ip:
                self.send_json(503, {"error": "The scan service is not configured for public use yet."})
                return False
        else:
            ip = self.client_address[0]
        try:
            allowed = server.limited(ip)
        except server.ScanError as exc:
            self.send_json(exc.status, {"error": str(exc)})
            return False
        if not allowed:
            self.send_json(429, {"error": "Scan limit reached for this network. Wait a minute and try again."})
            return False
        return True

    def handle_failure(self, exc: Exception):
        if isinstance(exc, server.ScanError):
            self.send_json(exc.status, {"error": str(exc)})
        elif isinstance(exc, (json.JSONDecodeError, UnicodeDecodeError)):
            self.send_json(400, {"error": "Request must be valid JSON."})
        else:
            LOG.exception("Unexpected TrustPull function error")
            self.send_json(500, {"error": "The scan failed unexpectedly. Try again later."})

    def scan_github_request(self):
        if not self.check_rate_limit():
            return
        try:
            payload = json.loads(self.read_body(server.MAX_BODY))
            if not isinstance(payload, dict):
                raise server.ScanError("Expected a JSON object.")
            owner, repo_name = server.parse_repo_url(str(payload.get("url", "")))
            goal = str(payload.get("goal", ""))[:180]
            raw_stack = payload.get("stack", "")
            stack = [str(item)[:40] for item in raw_stack[:8] if str(item).strip()] if isinstance(raw_stack, list) else str(raw_stack)[:320]
            self.send_json(200, server.scan_github(owner, repo_name, goal, stack))
        except Exception as exc:
            self.handle_failure(exc)

    def scan_zip_request(self):
        if not self.check_rate_limit():
            return
        try:
            body = self.read_body(VERCEL_ZIP_BODY_LIMIT)
            self.send_json(200, server.scan_zip_payload(body, self.headers.get("Content-Type", "")))
        except Exception as exc:
            self.handle_failure(exc)

    def project_advice_request(self):
        if not self.check_rate_limit():
            return
        try:
            payload = json.loads(self.read_body(12_000))
            if not isinstance(payload, dict):
                raise server.ScanError("Expected a JSON object.")
            self.send_json(200, {"advice": server.generate_project_advice(payload), "provider": "OpenAI Responses API"})
        except Exception as exc:
            self.handle_failure(exc)

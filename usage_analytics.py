"""Provider-neutral analytics operations shared by local and Vercel HTTP adapters."""
from __future__ import annotations

import hashlib
import re
import uuid
from urllib.parse import parse_qs, urlsplit

import server


def record_event(payload: dict, access_token: str = "") -> None:
    try:
        event_id = str(uuid.UUID(str(payload.get("event_id", ""))))
        visitor_id = str(uuid.UUID(str(payload.get("visitor_id", ""))))
    except ValueError as exc:
        raise server.ScanError("Invalid analytics event identifiers.") from exc
    event_type = str(payload.get("event_type", ""))
    if event_type not in {"page_view", "login", "scan_completed"}:
        raise server.ScanError("Unsupported analytics event.")

    user = server.analytics_auth_user(access_token) if access_token else None
    if event_type == "login" and not user:
        raise server.ScanError("A verified sign-in is required for this event.", 401)

    actor_id, name = None, None
    if user:
        try:
            actor_id = str(uuid.UUID(str(user["id"])))
        except (KeyError, ValueError) as exc:
            raise server.ScanError("Could not verify the signed-in account.", 401) from exc
        metadata = user.get("user_metadata") or {}
        if not isinstance(metadata, dict):
            metadata = {}
        name = str(metadata.get("full_name") or metadata.get("name") or "").strip()
        name = re.sub(r"[\x00-\x1f\x7f]", "", name)[:80] or None

    server.analytics_service_request(
        "POST",
        "rest/v1/trustpull_usage_events?on_conflict=event_id",
        {
            "event_id": event_id,
            "event_type": event_type,
            "actor_id": actor_id,
            "display_name": name,
            "visitor_hash": hashlib.sha256(visitor_id.encode("ascii")).hexdigest(),
        },
        {"Prefer": "resolution=ignore-duplicates,return=minimal"},
    )


def delete_events(payload: dict, access_token: str = "") -> None:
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
    if access_token:
        user = server.analytics_auth_user(access_token)
        actor_id = str(uuid.UUID(str(user["id"])))
        server.analytics_service_request(
            "DELETE",
            f"rest/v1/trustpull_usage_events?actor_id=eq.{actor_id}",
            extra_headers={"Prefer": "return=minimal"},
        )


def summary(access_token: str, days: int) -> dict:
    user = server.analytics_auth_user(access_token)
    if not server.analytics_owner(str(user.get("id", ""))):
        raise server.ScanError("This account is not authorized to view TrustPull analytics.", 403)
    return server.analytics_service_request(
        "POST", "rest/v1/rpc/trustpull_analytics_summary", {"p_days": max(1, min(365, int(days)))}
    )


def parse_days(path: str) -> int:
    try:
        return max(1, min(365, int(parse_qs(urlsplit(path).query).get("days", ["90"])[0])))
    except ValueError as exc:
        raise server.ScanError("Choose a supported reporting period.") from exc


def access_token(authorization: str) -> str:
    if not authorization.startswith("Bearer "):
        return ""
    return authorization[7:].strip()

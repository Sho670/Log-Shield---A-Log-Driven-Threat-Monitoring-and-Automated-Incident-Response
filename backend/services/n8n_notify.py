"""
Incident response automation: notifies an n8n workflow via webhook when an
alert needs downstream action (email, Slack-style notification, ticketing,
etc. - whatever the imported n8n workflow is configured to do).

This is intentionally a thin, best-effort integration: LogSHIELD's job is to
POST a structured payload to n8n's webhook URL; everything after that
(routing, formatting, which channels to notify) lives inside the n8n
workflow itself, which is fully editable in n8n's own UI without touching
this codebase. See n8n/workflows/logshield-incident-response.json for the
importable starter workflow.
"""
from typing import Any, Dict

import httpx
from loguru import logger

from app.core.config import settings
from app.services import async_utils

TIMEOUT = httpx.Timeout(5.0)


async def trigger_incident_webhook(alert: Dict[str, Any]) -> Dict[str, Any]:
    """POST an alert payload to the configured n8n webhook. Returns a
    status dict; never raises, so a missing/unreachable n8n instance never
    breaks alert creation or the API request that triggered it."""
    if not settings.N8N_WEBHOOK_URL:
        logger.info("n8n webhook not configured (N8N_WEBHOOK_URL empty) - skipping notification")
        return {"triggered": False, "reason": "not_configured"}

    payload = {
        "alert_id": alert.get("id"),
        "title": alert.get("title"),
        "attack_type": alert.get("attack_type"),
        "severity": alert.get("severity"),
        "risk_score": alert.get("risk_score"),
        "confidence_score": alert.get("confidence_score"),
        "source_ip": alert.get("source_ip"),
        "mitre_technique": alert.get("mitre_technique"),
        "reason": alert.get("reason"),
        "suggested_mitigation": alert.get("suggested_mitigation"),
        "created_at": alert.get("created_at"),
    }

    try:
        async with httpx.AsyncClient(timeout=TIMEOUT) as client:
            resp = await client.post(settings.N8N_WEBHOOK_URL, json=payload)
        if resp.status_code >= 400:
            logger.warning(
                "n8n webhook returned HTTP {} for alert {}: {}",
                resp.status_code, alert.get("id"), resp.text[:300],
            )
            return {"triggered": False, "reason": f"http_{resp.status_code}"}
        logger.info("n8n webhook triggered successfully for alert {}", alert.get("id"))
        return {"triggered": True}
    except httpx.HTTPError as exc:
        logger.warning(
            "n8n webhook errored for alert {}: {}: {}", alert.get("id"), type(exc).__name__, exc
        )
        return {"triggered": False, "reason": str(exc)}


def trigger_incident_webhook_sync(alert: Dict[str, Any]) -> Dict[str, Any]:
    """Sync wrapper for use from non-async code paths, safe whether or not
    the caller already has a running event loop (see app.services.async_utils)."""
    try:
        return async_utils.run_async(lambda: trigger_incident_webhook(alert))
    except Exception as exc:  # noqa: BLE001 - never let a notification failure break alert creation
        logger.warning("n8n sync webhook trigger failed unexpectedly: {}", exc)
        return {"triggered": False, "reason": str(exc)}

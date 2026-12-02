"""
SMS alert notifications via Twilio's REST API (plain HTTP via httpx, no
Twilio SDK dependency needed - keeps requirements.txt lean, consistent
with how n8n_notify.py and threat_intel.py call external APIs directly).

Twilio is used because there is no indefinitely-free, unlimited SMS
gateway; its free trial provides real usable credit and is the standard
choice for a project like this. Same "bring your own free-tier account"
pattern as the AbuseIPDB/OTX/URLHaus keys elsewhere in Settings.

Every function degrades gracefully (returns a status dict, never raises)
when Twilio isn't configured, matching email_service.py and n8n_notify.py.
"""
from typing import Any, Dict

import httpx
from loguru import logger

from app.core.config import settings
from app.services import async_utils

TIMEOUT = httpx.Timeout(8.0)


def is_configured() -> bool:
    return bool(settings.TWILIO_ACCOUNT_SID and settings.TWILIO_AUTH_TOKEN and settings.TWILIO_FROM_NUMBER)


def format_alert_sms(alert: Dict[str, Any]) -> str:
    """Twilio trial accounts and carriers alike prefer short messages -
    keep this to a single SMS segment's worth of text where possible."""
    severity = str(alert.get("severity") or "").upper()
    title = alert.get("title") or "Security Alert"
    source_ip = alert.get("source_ip") or "unknown IP"
    risk = alert.get("risk_score")
    return f"[LogSHIELD {severity}] {title} from {source_ip} (risk {risk}/100). Check the dashboard for details."


async def send_sms(to_number: str, body: str) -> Dict[str, Any]:
    if not is_configured():
        logger.info("SMS not sent to {}: Twilio not configured", to_number)
        return {"sent": False, "reason": "not_configured"}
    if not to_number:
        return {"sent": False, "reason": "no_recipient"}

    url = f"https://api.twilio.com/2010-04-01/Accounts/{settings.TWILIO_ACCOUNT_SID}/Messages.json"
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT) as client:
            resp = await client.post(
                url,
                auth=(settings.TWILIO_ACCOUNT_SID, settings.TWILIO_AUTH_TOKEN),
                data={
                    "From": settings.TWILIO_FROM_NUMBER,
                    "To": to_number,
                    "Body": body[:1500],  # Twilio's own hard cap per message
                },
            )
        if resp.status_code >= 400:
            logger.warning("Twilio SMS failed for {}: HTTP {} - {}", to_number, resp.status_code, resp.text[:300])
            return {"sent": False, "reason": f"http_{resp.status_code}"}
        logger.info("SMS sent to {}", to_number)
        return {"sent": True}
    except httpx.HTTPError as exc:
        logger.warning("Twilio SMS errored for {}: {}: {}", to_number, type(exc).__name__, exc)
        return {"sent": False, "reason": str(exc)}


def send_sms_sync(to_number: str, body: str) -> Dict[str, Any]:
    """Sync wrapper for use from non-async code paths, safe whether or not
    the caller already has a running event loop (see app.services.async_utils)."""
    try:
        return async_utils.run_async(lambda: send_sms(to_number, body))
    except Exception as exc:  # noqa: BLE001 - never let SMS failure break alert creation
        logger.warning("SMS sync send failed unexpectedly: {}", exc)
        return {"sent": False, "reason": str(exc)}

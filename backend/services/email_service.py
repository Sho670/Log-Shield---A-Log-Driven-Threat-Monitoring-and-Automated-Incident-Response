"""
Email sending via SMTP (aiosmtplib). Like the n8n and threat-intel
integrations, this degrades gracefully: a missing SMTP config or a send
failure is logged and returned as a status dict, never raised, so it can
never break alert creation or an API request.
"""
from email.message import EmailMessage
from typing import Any, Dict

import aiosmtplib
from loguru import logger

from app.core.config import settings
from app.services import async_utils


def is_configured() -> bool:
    return bool(settings.SMTP_HOST and settings.SMTP_USER and settings.SMTP_PASSWORD)


async def send_email(to: str, subject: str, body: str) -> Dict[str, Any]:
    if not is_configured():
        logger.info("Email send skipped: SMTP not configured (SMTP_HOST/SMTP_USER/SMTP_PASSWORD)")
        return {"sent": False, "reason": "not_configured"}

    message = EmailMessage()
    message["From"] = settings.SMTP_FROM
    message["To"] = to
    message["Subject"] = subject
    message.set_content(body)

    try:
        await aiosmtplib.send(
            message,
            hostname=settings.SMTP_HOST,
            port=settings.SMTP_PORT,
            username=settings.SMTP_USER,
            password=settings.SMTP_PASSWORD,
            start_tls=True,
            timeout=10,
        )
        logger.info("Email sent successfully to {}", to)
        return {"sent": True}
    except Exception as exc:  # noqa: BLE001 - any SMTP/network failure should degrade gracefully
        logger.warning("Email send failed to {}: {}: {}", to, type(exc).__name__, exc)
        return {"sent": False, "reason": f"{type(exc).__name__}: {exc}"}


def send_email_sync(to: str, subject: str, body: str) -> Dict[str, Any]:
    """Sync wrapper for use from non-async code paths, safe whether or not
    the caller already has a running event loop (see app.services.async_utils)."""
    try:
        return async_utils.run_async(lambda: send_email(to, subject, body))
    except Exception as exc:  # noqa: BLE001
        logger.warning("Email sync wrapper failed unexpectedly: {}", exc)
        return {"sent": False, "reason": str(exc)}


def format_alert_email(alert: Dict[str, Any]) -> tuple:
    subject = f"[LogSHIELD] {alert.get('severity', '').upper()} alert: {alert.get('title')}"
    body = (
        f"LogSHIELD detected a {alert.get('severity')} severity alert.\n\n"
        f"Title: {alert.get('title')}\n"
        f"Attack Type: {alert.get('attack_type')}\n"
        f"Source IP: {alert.get('source_ip') or 'N/A'}\n"
        f"Risk Score: {alert.get('risk_score')}/100\n"
        f"Confidence: {round((alert.get('confidence_score') or 0) * 100)}%\n"
        f"MITRE Technique: {alert.get('mitre_technique') or 'N/A'}\n\n"
        f"Reason: {alert.get('reason') or 'N/A'}\n\n"
        f"Suggested Mitigation:\n{alert.get('suggested_mitigation') or 'N/A'}\n\n"
        f"--\nThis is an automated notification from your self-hosted LogSHIELD instance."
    )
    return subject, body

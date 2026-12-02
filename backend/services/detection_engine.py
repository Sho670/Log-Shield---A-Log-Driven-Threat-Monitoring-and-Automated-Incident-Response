"""
Detection orchestration: runs the Sigma-style rule engine and the active ML
model over a batch of logs, and persists the results as Alert / Prediction
rows.

Idempotency: rule-based alerts are keyed on (log_id, attack_type) so
re-running detection over the same time window doesn't create duplicates.
ML predictions are only computed for logs that don't already have a
Prediction row for the given model.
"""
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.db.models import Alert, LogEntry, Prediction, Severity
from app.ml import model_manager
from app.ml.model_manager import ModelType
from app.services import app_settings, email_service, n8n_notify, sigma_engine, sms_service
from app.services.mitre_mapping import get_technique

_DEFAULT_NOTIFY_SEVERITIES = ("critical", "high")


def _notify_if_high_priority(db: Session, alert: Alert) -> None:
    """Best-effort n8n webhook + email + SMS trigger for high-priority
    alerts, per the configurable notify_severities setting (defaults to
    critical/high). Never raises - a notification failure should never
    break alert creation."""
    alert_severity = alert.severity.value if hasattr(alert.severity, "value") else alert.severity
    notify_severities = app_settings.get_setting(db, "notify_severities") or list(_DEFAULT_NOTIFY_SEVERITIES)
    if alert_severity not in notify_severities:
        return

    payload = {
        "id": alert.id,
        "title": alert.title,
        "attack_type": alert.attack_type,
        "severity": alert_severity,
        "risk_score": alert.risk_score,
        "confidence_score": alert.confidence_score,
        "source_ip": alert.source_ip,
        "mitre_technique": alert.mitre_technique,
        "reason": alert.reason,
        "suggested_mitigation": alert.suggested_mitigation,
        "created_at": alert.created_at.isoformat() if alert.created_at else None,
    }
    n8n_notify.trigger_incident_webhook_sync(payload)

    email_enabled = app_settings.get_setting(db, "notify_email_enabled")
    recipient = app_settings.get_setting(db, "notify_email_recipient")
    if email_enabled and recipient:
        subject, body = email_service.format_alert_email(payload)
        email_service.send_email_sync(recipient, subject, body)

    sms_enabled = app_settings.get_setting(db, "notify_sms_enabled")
    sms_recipient = app_settings.get_setting(db, "notify_sms_recipient")
    if sms_enabled and sms_recipient:
        sms_body = sms_service.format_alert_sms(payload)
        sms_service.send_sms_sync(sms_recipient, sms_body)

ANOMALY_ALERT_THRESHOLD = 0.65


def _log_to_dict(log: LogEntry) -> Dict[str, Any]:
    return {
        "id": log.id,
        "timestamp": log.timestamp,
        "hostname": log.hostname,
        "source_ip": log.source_ip,
        "destination_ip": log.destination_ip,
        "username": log.username,
        "action": log.action,
        "protocol": log.protocol,
        "status": log.status,
        "severity": log.severity.value if hasattr(log.severity, "value") else log.severity,
        "event_type": log.event_type,
        "source_type": log.source_type,
        "raw_message": log.raw_message,
        "parsed_fields": log.parsed_fields,
    }


def _severity_str_to_enum(severity: str) -> Severity:
    try:
        return Severity(severity.lower())
    except ValueError:
        return Severity.MEDIUM


def run_rule_engine(db: Session, logs: List[LogEntry]) -> int:
    """Evaluate all Sigma-style rules against the given logs and create
    Alert rows for new matches. Returns the count of alerts created."""
    if not logs:
        return 0

    rules = sigma_engine.load_rules()
    log_dicts = [_log_to_dict(log) for log in logs]
    log_by_id = {log.id: log for log in logs}

    matches = sigma_engine.evaluate_rules(rules, log_dicts)

    # Avoid duplicate alerts: check existing (log_id, attack_type) pairs
    # among the logs in this batch.
    log_ids = list(log_by_id.keys())
    existing = (
        db.query(Alert.log_id, Alert.attack_type)
        .filter(Alert.log_id.in_(log_ids))
        .all()
    )
    existing_pairs = {(log_id, attack_type) for log_id, attack_type in existing}

    created = 0
    created_alerts: List[Alert] = []
    for match in matches:
        rule = match.rule
        trigger_log_id = match.triggering_log_id
        key = (trigger_log_id, rule.attack_type)
        if key in existing_pairs:
            continue
        existing_pairs.add(key)

        trigger_log = log_by_id.get(trigger_log_id)
        mitre_id = rule.mitre[0] if rule.mitre else None
        technique = get_technique(mitre_id)

        reason = rule.description
        if match.group_key:
            reason += f" (grouped by {match.group_key}, {len(match.log_ids)} matching events)"

        risk_score = {"critical": 95, "high": 80, "medium": 55, "low": 30, "info": 10}.get(
            rule.severity, 50
        )

        alert = Alert(
            log_id=trigger_log_id,
            title=rule.title,
            attack_type=rule.attack_type,
            severity=_severity_str_to_enum(rule.severity),
            confidence_score=0.9,  # rule-based matches are high-confidence by design
            risk_score=risk_score,
            reason=reason,
            suggested_mitigation=rule.suggested_mitigation,
            mitre_technique=f"{mitre_id} - {technique['name']}" if technique else mitre_id,
            source_ip=trigger_log.source_ip if trigger_log else None,
            status="open",
        )
        db.add(alert)
        created_alerts.append(alert)
        created += 1

    db.commit()

    for alert in created_alerts:
        _notify_if_high_priority(db, alert)

    return created


def run_ml_detection(db: Session, model_type: ModelType, logs: List[LogEntry]) -> Dict[str, int]:
    """Run the given ML model over logs that don't yet have a Prediction
    for that model, persist Prediction rows, and create Alert rows for
    high-confidence anomalies/attacks. Returns counts of predictions and
    alerts created."""
    if not logs:
        return {"predictions_created": 0, "alerts_created": 0}

    if not model_manager.is_trained(model_type):
        return {"predictions_created": 0, "alerts_created": 0, "error": "model_not_trained"}

    log_ids = [log.id for log in logs]
    already_scored = {
        row.log_id
        for row in db.query(Prediction.log_id)
        .filter(Prediction.log_id.in_(log_ids), Prediction.model_name == model_type)
        .all()
    }
    unscored_logs = [log for log in logs if log.id not in already_scored]
    if not unscored_logs:
        return {"predictions_created": 0, "alerts_created": 0}

    log_dicts = [_log_to_dict(log) for log in unscored_logs]
    results = model_manager.predict(model_type, log_dicts)

    predictions_created = 0
    alerts_created = 0
    created_alerts: List[Alert] = []

    # Dedup ML alerts the same way as rule alerts.
    existing = (
        db.query(Alert.log_id, Alert.attack_type)
        .filter(Alert.log_id.in_([log.id for log in unscored_logs]))
        .all()
    )
    existing_pairs = {(log_id, attack_type) for log_id, attack_type in existing}
    attack_type_label = "Zero-Day Anomaly Detection" if model_type == "isolation_forest" else "AI-Flagged Suspicious Activity"

    for log, result in zip(unscored_logs, results):
        prediction = Prediction(
            log_id=log.id,
            model_name=model_type,
            is_anomaly=result["is_anomaly"],
            anomaly_score=result["anomaly_score"],
            predicted_class=result["predicted_class"],
            probability=result["probability"],
        )
        db.add(prediction)
        predictions_created += 1

        if result["is_anomaly"] and result["anomaly_score"] >= ANOMALY_ALERT_THRESHOLD:
            key = (log.id, attack_type_label)
            if key in existing_pairs:
                continue
            existing_pairs.add(key)

            confidence = result["probability"]
            risk_score = int(min(100, max(0, confidence * 100)))
            severity = (
                Severity.CRITICAL if confidence >= 0.9 else
                Severity.HIGH if confidence >= 0.75 else
                Severity.MEDIUM
            )

            alert = Alert(
                log_id=log.id,
                title=attack_type_label,
                attack_type=attack_type_label,
                severity=severity,
                confidence_score=confidence,
                risk_score=risk_score,
                reason=(
                    f"{model_type.replace('_', ' ').title()} model flagged this event as "
                    f"'{result['predicted_class']}' with a score of {confidence:.2f}."
                ),
                suggested_mitigation=(
                    "Review this event manually - it deviates from the normal pattern learned "
                    "from your historical logs. Correlate with related logs from the same "
                    "source IP/user around this timestamp."
                ),
                mitre_technique="T1499" if model_type == "isolation_forest" else None,
                source_ip=log.source_ip,
                status="open",
            )
            db.add(alert)
            created_alerts.append(alert)
            alerts_created += 1

    db.commit()

    for alert in created_alerts:
        _notify_if_high_priority(db, alert)

    return {"predictions_created": predictions_created, "alerts_created": alerts_created}


def run_full_detection(
    db: Session, model_type: Optional[ModelType], lookback_hours: int = 24
) -> Dict[str, Any]:
    since = datetime.utcnow() - timedelta(hours=lookback_hours)
    logs = db.query(LogEntry).filter(LogEntry.timestamp >= since).all()

    rule_alerts = run_rule_engine(db, logs)
    ml_result = {"predictions_created": 0, "alerts_created": 0}
    if model_type:
        ml_result = run_ml_detection(db, model_type, logs)

    return {
        "logs_analyzed": len(logs),
        "rule_based_alerts_created": rule_alerts,
        "ml_predictions_created": ml_result.get("predictions_created", 0),
        "ml_alerts_created": ml_result.get("alerts_created", 0),
        "model_used": model_type,
    }

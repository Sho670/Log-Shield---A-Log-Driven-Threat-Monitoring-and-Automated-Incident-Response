"""
Analytics aggregation for the dashboard/Analytics page charts.

All queries are plain SQLAlchemy aggregates over the logs/alerts/predictions
tables - no separate analytics datastore, since the data volumes expected
for this project don't need one.
"""
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any, Dict, List

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.db.models import Alert, LogEntry, Severity, ThreatIntelligence


def logs_over_time(db: Session, hours: int = 24) -> List[Dict[str, Any]]:
    """Hourly log volume buckets for the last `hours` hours."""
    since = datetime.utcnow() - timedelta(hours=hours)
    rows = db.query(LogEntry.timestamp).filter(LogEntry.timestamp >= since).all()

    buckets: Dict[str, int] = defaultdict(int)
    for (ts,) in rows:
        bucket_key = ts.strftime("%Y-%m-%dT%H:00")
        buckets[bucket_key] += 1

    # Fill empty hours with 0 so the chart doesn't have gaps.
    result = []
    cursor = since.replace(minute=0, second=0, microsecond=0)
    now = datetime.utcnow()
    while cursor <= now:
        key = cursor.strftime("%Y-%m-%dT%H:00")
        result.append({"time": key, "count": buckets.get(key, 0)})
        cursor += timedelta(hours=1)
    return result


def attack_timeline(db: Session, days: int = 7) -> List[Dict[str, Any]]:
    """Daily alert counts broken down by severity, for the last `days` days."""
    since = datetime.utcnow() - timedelta(days=days)
    rows = db.query(Alert.created_at, Alert.severity).filter(Alert.created_at >= since).all()

    buckets: Dict[str, Dict[str, int]] = defaultdict(
        lambda: {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    )
    for created_at, severity in rows:
        key = created_at.strftime("%Y-%m-%d")
        sev = severity.value if hasattr(severity, "value") else severity
        buckets[key][sev] = buckets[key].get(sev, 0) + 1

    result = []
    cursor = since.replace(hour=0, minute=0, second=0, microsecond=0)
    today = datetime.utcnow().replace(hour=0, minute=0, second=0, microsecond=0)
    while cursor <= today:
        key = cursor.strftime("%Y-%m-%d")
        entry = {"date": key, **buckets.get(key, {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0})}
        result.append(entry)
        cursor += timedelta(days=1)
    return result


def severity_distribution(db: Session) -> List[Dict[str, Any]]:
    rows = (
        db.query(LogEntry.severity, func.count(LogEntry.id))
        .group_by(LogEntry.severity)
        .all()
    )
    return [
        {"severity": sev.value if hasattr(sev, "value") else sev, "count": count}
        for sev, count in rows
    ]


def attack_type_distribution(db: Session, limit: int = 10) -> List[Dict[str, Any]]:
    rows = (
        db.query(Alert.attack_type, func.count(Alert.id).label("count"))
        .group_by(Alert.attack_type)
        .order_by(func.count(Alert.id).desc())
        .limit(limit)
        .all()
    )
    return [{"attack_type": a, "count": c} for a, c in rows]


def top_source_ips(db: Session, limit: int = 10) -> List[Dict[str, Any]]:
    rows = (
        db.query(LogEntry.source_ip, func.count(LogEntry.id).label("count"))
        .filter(LogEntry.source_ip.isnot(None))
        .group_by(LogEntry.source_ip)
        .order_by(func.count(LogEntry.id).desc())
        .limit(limit)
        .all()
    )
    return [{"ip": ip, "count": c} for ip, c in rows]


def top_target_ips(db: Session, limit: int = 10) -> List[Dict[str, Any]]:
    rows = (
        db.query(LogEntry.destination_ip, func.count(LogEntry.id).label("count"))
        .filter(LogEntry.destination_ip.isnot(None))
        .group_by(LogEntry.destination_ip)
        .order_by(func.count(LogEntry.id).desc())
        .limit(limit)
        .all()
    )
    return [{"ip": ip, "count": c} for ip, c in rows]


def country_distribution(db: Session, limit: int = 10) -> List[Dict[str, Any]]:
    """Country breakdown of IPs that have been looked up via Threat
    Intelligence. Only covers IPs an analyst has actually searched, since
    LogSHIELD doesn't do bulk geo-enrichment of every log line."""
    rows = (
        db.query(ThreatIntelligence.country, func.count(ThreatIntelligence.id).label("count"))
        .filter(ThreatIntelligence.country.isnot(None))
        .group_by(ThreatIntelligence.country)
        .order_by(func.count(ThreatIntelligence.id).desc())
        .limit(limit)
        .all()
    )
    return [{"country": c, "count": n} for c, n in rows]


def mitre_coverage(db: Session) -> List[Dict[str, Any]]:
    rows = (
        db.query(Alert.mitre_technique, func.count(Alert.id).label("count"))
        .filter(Alert.mitre_technique.isnot(None))
        .group_by(Alert.mitre_technique)
        .order_by(func.count(Alert.id).desc())
        .all()
    )
    return [{"technique": t, "count": c} for t, c in rows]


def incident_trends(db: Session, days: int = 14) -> List[Dict[str, Any]]:
    """Daily open vs. resolved alert counts, for tracking triage velocity."""
    since = datetime.utcnow() - timedelta(days=days)
    rows = db.query(Alert.created_at, Alert.status).filter(Alert.created_at >= since).all()

    buckets: Dict[str, Dict[str, int]] = defaultdict(lambda: {"open": 0, "resolved": 0})
    for created_at, status in rows:
        key = created_at.strftime("%Y-%m-%d")
        if status in ("resolved", "false_positive"):
            buckets[key]["resolved"] += 1
        else:
            buckets[key]["open"] += 1

    result = []
    cursor = since.replace(hour=0, minute=0, second=0, microsecond=0)
    today = datetime.utcnow().replace(hour=0, minute=0, second=0, microsecond=0)
    while cursor <= today:
        key = cursor.strftime("%Y-%m-%d")
        entry = {"date": key, **buckets.get(key, {"open": 0, "resolved": 0})}
        result.append(entry)
        cursor += timedelta(days=1)
    return result

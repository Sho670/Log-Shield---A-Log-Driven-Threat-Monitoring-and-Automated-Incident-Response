"""
Generic get/set helpers for the `settings` key-value table, plus the
well-known setting keys/defaults LogSHIELD uses.
"""
from typing import Any, Dict

from sqlalchemy.orm import Session

from app.db.models import Setting

DEFAULTS: Dict[str, Any] = {
    "notify_severities": ["critical", "high"],
    "notify_email_enabled": False,
    "notify_email_recipient": "",
    "notify_sms_enabled": False,
    "notify_sms_recipient": "",
    "retention_days": 90,
    "active_ml_model": None,
}


def get_setting(db: Session, key: str) -> Any:
    row = db.query(Setting).filter(Setting.key == key).first()
    if row is not None:
        return row.value
    return DEFAULTS.get(key)


def set_setting(db: Session, key: str, value: Any) -> Any:
    row = db.query(Setting).filter(Setting.key == key).first()
    if row:
        row.value = value
    else:
        row = Setting(key=key, value=value)
        db.add(row)
    db.commit()
    return value


def get_all_settings(db: Session) -> Dict[str, Any]:
    rows = {row.key: row.value for row in db.query(Setting).all()}
    return {**DEFAULTS, **rows}

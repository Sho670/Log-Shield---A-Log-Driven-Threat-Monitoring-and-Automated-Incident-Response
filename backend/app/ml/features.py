"""
Feature engineering for LogSHIELD's ML detection engine.

Converts a normalized log dict (as produced by app.services.log_parser, or
loaded from the `logs` table) into a fixed-length numeric feature vector
suitable for scikit-learn / XGBoost.

Design notes:
- No pre-trained embeddings or external services are used (keeps the whole
  pipeline free/local per the project constraints).
- High-cardinality categorical fields (event_type, source_type, protocol)
  are encoded with a bounded hashing trick rather than one-hot encoding, so
  the feature space stays fixed-size regardless of how many distinct event
  types appear over time.
"""
import hashlib
from datetime import datetime
from typing import Any, Dict, List, Tuple

import numpy as np

HASH_BUCKETS = 16

FEATURE_NAMES = [
    "hour_of_day",
    "day_of_week",
    "severity_numeric",
    "is_failure_status",
    "has_source_ip",
    "has_username",
    "message_length",
    *[f"event_type_hash_{i}" for i in range(HASH_BUCKETS)],
    *[f"source_type_hash_{i}" for i in range(HASH_BUCKETS)],
]

_SEVERITY_NUMERIC = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_FAILURE_STATUSES = {"failure", "blocked", "denied", "failed", "rejected"}


def _hash_bucket_vector(value: str, buckets: int = HASH_BUCKETS) -> List[float]:
    vec = [0.0] * buckets
    if not value:
        return vec
    digest = hashlib.md5(value.encode("utf-8")).hexdigest()
    idx = int(digest, 16) % buckets
    vec[idx] = 1.0
    return vec


def extract_features(log: Dict[str, Any]) -> List[float]:
    ts: datetime = log.get("timestamp") or datetime.utcnow()
    severity = str(log.get("severity") or "info").lower()
    status = str(log.get("status") or "").lower()
    raw_message = log.get("raw_message") or ""

    features: List[float] = [
        float(ts.hour),
        float(ts.weekday()),
        float(_SEVERITY_NUMERIC.get(severity, 0)),
        1.0 if status in _FAILURE_STATUSES else 0.0,
        1.0 if log.get("source_ip") else 0.0,
        1.0 if log.get("username") else 0.0,
        float(len(raw_message)),
    ]
    features += _hash_bucket_vector(str(log.get("event_type") or ""))
    features += _hash_bucket_vector(str(log.get("source_type") or ""))
    return features


def build_feature_matrix(logs: List[Dict[str, Any]]) -> Tuple[np.ndarray, List[str]]:
    matrix = np.array([extract_features(log) for log in logs], dtype=float)
    return matrix, FEATURE_NAMES


def heuristic_label(log: Dict[str, Any]) -> int:
    """Bootstrap label for supervised training: 1 (attack) if the log's
    severity is high/critical, 0 (benign) otherwise.

    This is a heuristic stand-in for analyst-confirmed ground truth. In a
    real deployment, labels should come from confirmed/dismissed alerts
    (see Alert.status) rather than from severity alone; that upgrade path
    is straightforward once enough analyst feedback has accumulated.
    """
    severity = str(log.get("severity") or "info").lower()
    return 1 if severity in ("high", "critical") else 0

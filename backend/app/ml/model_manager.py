"""
ML model lifecycle management: train, persist (joblib), load, and predict.

Three interchangeable model types are supported, matching the spec:
- isolation_forest: unsupervised anomaly detection (no labels needed).
- random_forest: supervised binary classifier (attack vs. benign).
- xgboost: supervised binary classifier (attack vs. benign).

Supervised models are bootstrap-trained on heuristic labels derived from
log severity (see app.ml.features.heuristic_label) since no analyst-labeled
dataset exists yet. This is clearly surfaced in the training result so
users understand the model quality depends on how much log volume/variety
has been ingested.
"""
import json
from dataclasses import dataclass, asdict
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score
from xgboost import XGBClassifier

from app.ml.features import build_feature_matrix, heuristic_label

ModelType = Literal["isolation_forest", "random_forest", "xgboost"]

ARTIFACTS_DIR = Path(__file__).resolve().parent / "artifacts"
ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)

MIN_TRAINING_SAMPLES = 20


@dataclass
class TrainingResult:
    model_type: str
    trained_at: str
    samples_used: int
    metrics: Dict[str, float]
    feature_count: int


def _model_path(model_type: ModelType) -> Path:
    return ARTIFACTS_DIR / f"{model_type}.joblib"


def _metadata_path(model_type: ModelType) -> Path:
    return ARTIFACTS_DIR / f"{model_type}.meta.json"


def _save_metadata(result: TrainingResult) -> None:
    _metadata_path(result.model_type).write_text(json.dumps(asdict(result), indent=2))


def load_metadata(model_type: ModelType) -> Optional[Dict[str, Any]]:
    path = _metadata_path(model_type)
    if not path.exists():
        return None
    return json.loads(path.read_text())


def is_trained(model_type: ModelType) -> bool:
    return _model_path(model_type).exists()


def train_model(model_type: ModelType, logs: List[Dict[str, Any]]) -> TrainingResult:
    if len(logs) < MIN_TRAINING_SAMPLES:
        raise ValueError(
            f"Need at least {MIN_TRAINING_SAMPLES} logs to train a model "
            f"(got {len(logs)}). Ingest more logs first."
        )

    X, feature_names = build_feature_matrix(logs)

    if model_type == "isolation_forest":
        model = IsolationForest(n_estimators=200, contamination=0.1, random_state=42)
        model.fit(X)
        # Isolation Forest has no accuracy metric in the supervised sense;
        # report the fraction it flags as anomalous on its own training data.
        preds = model.predict(X)  # -1 = anomaly, 1 = normal
        anomaly_rate = float(np.mean(preds == -1))
        metrics = {"anomaly_rate": round(anomaly_rate, 4)}

    elif model_type in ("random_forest", "xgboost"):
        y = np.array([heuristic_label(log) for log in logs])

        if len(set(y.tolist())) < 2:
            raise ValueError(
                "Training data has only one class (all logs are the same "
                "heuristic label). Ingest a wider mix of severities before "
                "training a supervised model."
            )

        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.25, random_state=42, stratify=y
        )

        if model_type == "random_forest":
            model = RandomForestClassifier(n_estimators=200, max_depth=12, random_state=42)
        else:
            model = XGBClassifier(
                n_estimators=200,
                max_depth=6,
                learning_rate=0.1,
                eval_metric="logloss",
                random_state=42,
            )

        model.fit(X_train, y_train)
        y_pred = model.predict(X_test)
        metrics = {
            "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
            "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
            "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
            "f1_score": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
        }
    else:
        raise ValueError(f"Unknown model_type: {model_type}")

    joblib.dump(model, _model_path(model_type))

    result = TrainingResult(
        model_type=model_type,
        trained_at=datetime.utcnow().isoformat(),
        samples_used=len(logs),
        metrics=metrics,
        feature_count=X.shape[1],
    )
    _save_metadata(result)
    return result


def predict(model_type: ModelType, logs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Run inference for a batch of logs. Returns a list (same order as
    input) of dicts: {is_anomaly, anomaly_score, predicted_class, probability}."""
    if not is_trained(model_type):
        raise FileNotFoundError(
            f"No trained '{model_type}' model found. Train it first via POST /detection/train."
        )
    model = joblib.load(_model_path(model_type))
    X, _ = build_feature_matrix(logs)

    results = []
    if model_type == "isolation_forest":
        raw_scores = model.decision_function(X)  # higher = more normal
        preds = model.predict(X)  # -1 anomaly, 1 normal
        # Normalize decision_function output (~[-0.5, 0.5]) to a 0-1 anomaly score.
        for score, pred in zip(raw_scores, preds):
            anomaly_score = float(np.clip(0.5 - score, 0.0, 1.0))
            results.append(
                {
                    "is_anomaly": bool(pred == -1),
                    "anomaly_score": round(anomaly_score, 4),
                    "predicted_class": "anomaly" if pred == -1 else "normal",
                    "probability": round(anomaly_score, 4),
                }
            )
    else:
        proba = model.predict_proba(X)
        preds = model.predict(X)
        for p, pred in zip(proba, preds):
            attack_probability = float(p[1]) if len(p) > 1 else float(p[0])
            results.append(
                {
                    "is_anomaly": bool(pred == 1),
                    "anomaly_score": round(attack_probability, 4),
                    "predicted_class": "attack" if pred == 1 else "benign",
                    "probability": round(attack_probability, 4),
                }
            )
    return results


def list_all_models() -> List[Dict[str, Any]]:
    model_types: List[ModelType] = ["isolation_forest", "random_forest", "xgboost"]
    out = []
    for mt in model_types:
        meta = load_metadata(mt)
        out.append(
            {
                "model_type": mt,
                "trained": is_trained(mt),
                "metadata": meta,
            }
        )
    return out

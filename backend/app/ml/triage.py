"""ML-assisted triage model.

Trains a lightweight scikit-learn model to score alerts 0-100 by priority.
Features: severity, source, hour-of-day, rule matches, entity count, intel score.
Comes with a synthetic training set so it works out of the box; retrain on your
own labeled alerts with `python -m scripts.train_triage`.
"""

from __future__ import annotations

import os
import pickle
from datetime import datetime
from typing import Any

import numpy as np
from sklearn.ensemble import RandomForestRegressor
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

MODEL_PATH = os.getenv("TRIAGE_MODEL_PATH", "/data/triage_model.pkl")

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
SOURCE_ORDER = {"wazuh": 0, "suricata": 1, "syslog": 2, "cloud": 3, "identity": 4, "email": 5, "custom": 6}


def _hour(ts: Any) -> int:
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00")).hour
    except Exception:
        return 12


def extract_features(alert: dict[str, Any]) -> list[float]:
    sev = SEVERITY_ORDER.get((alert.get("severity") or "low").lower(), 0)
    src = SOURCE_ORDER.get((alert.get("source") or "custom").lower(), 6)
    hour = _hour(alert.get("@timestamp"))
    rule_matches = len(alert.get("detection") or [])
    intel_score = float(alert.get("intel_score") or 0)
    full_log = str(alert.get("full_log") or "")
    entity_count = len([t for t in ("ip", "user", "host", "domain", "file", "email") if t in full_log.lower()])
    return [float(sev), float(src), float(hour), float(rule_matches), intel_score, float(entity_count)]


def _synthetic_training_data() -> tuple[list[list[float]], list[float]]:
    X: list[list[float]] = []
    y: list[float] = []
    samples = [
        ([3, 0, 2, 3, 80, 2], 95),
        ([3, 0, 14, 1, 20, 1], 70),
        ([2, 1, 10, 2, 50, 1], 60),
        ([1, 2, 9, 1, 10, 1], 35),
        ([0, 6, 8, 0, 5, 0], 10),
        ([3, 3, 3, 2, 90, 3], 90),
        ([2, 4, 11, 1, 30, 2], 50),
        ([0, 5, 16, 0, 0, 0], 5),
        ([3, 0, 4, 3, 95, 2], 98),
        ([1, 1, 12, 0, 0, 1], 20),
    ]
    for features, score in samples:
        X.append(features)
        y.append(float(score))
    return X, y


class TriageModel:
    def __init__(self) -> None:
        self.model: Pipeline | None = None
        self.trained = False

    def train(self, X: list[list[float]], y: list[float]) -> None:
        self.model = Pipeline(
            [
                ("scale", StandardScaler()),
                ("rf", RandomForestRegressor(n_estimators=100, random_state=42)),
            ]
        )
        self.model.fit(np.array(X), np.array(y))
        self.trained = True

    def predict(self, alert: dict[str, Any]) -> float:
        if self.model is None or not self.trained:
            return _heuristic(alert)
        features = np.array([extract_features(alert)])
        return float(self.model.predict(features)[0])

    def save(self, path: str = MODEL_PATH) -> None:
        if self.model is None:
            return
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "wb") as fh:
            pickle.dump(self.model, fh)

    def load(self, path: str = MODEL_PATH) -> bool:
        if not os.path.exists(path):
            return False
        try:
            with open(path, "rb") as fh:
                self.model = pickle.load(fh)
            self.trained = True
            return True
        except Exception:
            return False


def _heuristic(alert: dict[str, Any]) -> float:
    weight = {"critical": 40, "high": 25, "medium": 12, "low": 4}
    score = weight.get((alert.get("severity") or "low").lower(), 0)
    score += min(len(alert.get("detection") or []) * 15, 45)
    return min(score, 100)


_model: TriageModel | None = None


def get_model() -> TriageModel:
    global _model
    if _model is None:
        _model = TriageModel()
        if not _model.load():
            X, y = _synthetic_training_data()
            _model.train(X, y)
            _model.save()
    return _model

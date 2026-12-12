"""Retrain the triage model on labeled alert history.

Usage:
  docker compose exec backend python -m scripts.train_triage
Reads labeled alerts from OpenSearch (index soc-alerts, field 'label' = 0-100)
and retrains /data/triage_model.pkl.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.ml.triage import TriageModel, extract_features
from app.ingest.ingest import client, ALERTS_INDEX


def main() -> None:
    c = client()
    res = c.search(index=ALERTS_INDEX, body={"query": {"match_all": {}}, "size": 10000})
    hits = [h["_source"] for h in res["hits"]["hits"]]

    X, y = [], []
    for h in hits:
        label = h.get("label")
        if label is None:
            continue
        X.append(extract_features(h))
        y.append(float(label))

    if not X:
        print("No labeled alerts found in OpenSearch. Train with labeled data first.")
        return

    model = TriageModel()
    model.train(X, y)
    model.save()
    print(f"Trained triage model on {len(X)} labeled alerts -> /data/triage_model.pkl")


if __name__ == "__main__":
    main()

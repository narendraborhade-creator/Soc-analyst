"""Seed sample alerts into OpenSearch and Neo4j so the dashboard isn't empty on first run."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.graph.service import get_graph
from app.ingest.ingest import ALERTS_INDEX, client, ensure_index, index_alert

SAMPLES = [
    {
        "@timestamp": "2026-12-12T13:00:00Z",
        "rule": {"id": 1001, "level": 12, "description": "Repeated SSH brute-force attempts"},
        "agent": {"name": "web-01"},
        "source": "wazuh",
        "severity": "critical",
        "description": "Repeated SSH brute-force attempts",
        "full_log": "Dec 12 13:00:01 web-01 sshd[1234]: Failed password for root from 203.0.113.5",
        "srcip": "203.0.113.5",
        "dstip": "10.0.0.10",
        "raw": {},
    },
    {
        "@timestamp": "2026-12-12T13:05:00Z",
        "rule": {"id": 1002, "level": 9, "description": "Suspicious outbound connection"},
        "agent": {"name": "web-02"},
        "source": "wazuh",
        "severity": "high",
        "description": "Suspicious outbound connection",
        "full_log": "Dec 12 13:05:00 web-02 suricata[89]: ET TROJAN suspected C2 traffic",
        "srcip": "10.0.0.20",
        "dstip": "198.51.100.77",
        "raw": {},
    },
    {
        "@timestamp": "2026-12-12T13:10:00Z",
        "rule": {"id": 1003, "level": 6, "description": "Multiple failed logins"},
        "agent": {"name": "idp-01"},
        "source": "identity",
        "severity": "medium",
        "description": "Multiple failed logins",
        "full_log": "Dec 12 13:10:00 idp-01: pam_unix(sshd:auth): authentication failure for jdoe",
        "srcip": "192.168.1.50",
        "dstip": "10.0.0.30",
        "raw": {},
    },
]


def main() -> None:
    ensure_index()
    existing = client().count(index=ALERTS_INDEX).get("count", 0)
    if existing == 0:
        for alert in SAMPLES:
            index_alert(dict(alert))
        print(f"Seeded {len(SAMPLES)} sample alerts into {ALERTS_INDEX}")
    else:
        print(f"OpenSearch already has {existing} alerts; skipping duplicate OpenSearch seed")

    graph = get_graph()
    graph.ensure_constraints()
    for idx, alert in enumerate(SAMPLES, start=1):
        graph.index_alert(idx, alert)
    print(f"Indexed {len(SAMPLES)} sample alerts into Neo4j graph")


if __name__ == "__main__":
    main()

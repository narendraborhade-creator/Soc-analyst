"""Ingestion pipeline: Wazuh / syslog alerts -> OpenSearch."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

from opensearchpy import OpenSearch

from ..detection.engine import load_rules, match_event

OPENSEARCH_URL = os.getenv("OPENSEARCH_URL", "http://localhost:9200")
ALERTS_INDEX = "soc-alerts"
# Wazuh alerts live here by default; point WAZUH_ALERTS_FILE at a JSON-lines file to test.
WAZUH_ALERTS_FILE = os.getenv("WAZUH_ALERTS_FILE", "/var/ossec/logs/alerts/alerts.json")
SYSLOG_FILE = os.getenv("SYSLOG_FILE", "/var/log/syslog")

_RULES = load_rules()


def client() -> OpenSearch:
    return OpenSearch([OPENSEARCH_URL], verify_certs=False, ssl_show_warn=False)


def ensure_index() -> None:
    c = client()
    if not c.indices.exists(index=ALERTS_INDEX):
        c.indices.create(
            index=ALERTS_INDEX,
            body={
                "mappings": {
                    "properties": {
                        "@timestamp": {"type": "date"},
                        "rule": {"type": "object"},
                        "agent": {"type": "object"},
                        "source": {"type": "keyword"},
                        "severity": {"type": "keyword"},
                        "description": {"type": "text"},
                        "full_log": {"type": "text"},
                        "srcip": {"type": "ip"},
                        "dstip": {"type": "ip"},
                        "raw": {"type": "object", "enabled": True},
                    }
                }
            },
        )


def index_alert(alert: dict) -> None:
    hits = match_event(alert, _RULES)
    if hits:
        alert.setdefault("detection", []).extend([h.title for h in hits])
    c = client()
    c.index(index=ALERTS_INDEX, body=alert, refresh=True)


def tail_file(path: str):
    """Yield new lines appended to a file, like `tail -f`."""
    p = Path(path)
    if not p.exists():
        return
    with p.open("r", errors="replace") as fh:
        fh.seek(0, os.SEEK_END)
        while True:
            line = fh.readline()
            if not line:
                time.sleep(0.5)
                continue
            yield line


def parse_wazuh_line(line: str) -> dict | None:
    try:
        alert = json.loads(line)
    except json.JSONDecodeError:
        return None
    rule = alert.get("rule", {}) or {}
    level = rule.get("level", 0)
    severity = "critical" if level >= 12 else "high" if level >= 10 else "medium" if level >= 7 else "low"
    return {
        "@timestamp": alert.get("timestamp"),
        "rule": rule,
        "agent": alert.get("agent", {}),
        "source": "wazuh",
        "severity": severity,
        "description": rule.get("description", ""),
        "full_log": alert.get("full_log", ""),
        "srcip": alert.get("data", {}).get("srcip"),
        "dstip": alert.get("data", {}).get("dstip"),
        "raw": alert,
    }


def run_wazuh_tail() -> None:
    ensure_index()
    for line in tail_file(WAZUH_ALERTS_FILE):
        alert = parse_wazuh_line(line)
        if alert:
            index_alert(alert)


if __name__ == "__main__":
    run_wazuh_tail()

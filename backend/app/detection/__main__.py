"""CLI: test detection rules against a sample event."""

import json
import sys
from pathlib import Path

from .engine import load_rules, match_event

if __name__ == "__main__":
    rules = load_rules()
    print(f"Loaded {len(rules)} rules")
    event = json.loads(sys.stdin.read()) if not sys.stdin.isatty() else {}
    hits = match_event(event, rules)
    for r in hits:
        print(f"MATCH [{r.level}] {r.id}: {r.title}")

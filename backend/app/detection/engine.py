"""Lightweight Sigma-style detection engine.

Loads rules from detection/rules/ (YAML) and matches them against incoming
alert/raw events. No external Sigma dependency needed — implements the common
subset: title, id, level, description, detection.selection (field=value or
field contains value), fields, falsepositives.
"""

from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    import yaml  # type: ignore
except ImportError:  # pragma: no cover - pyyaml optional at runtime
    yaml = None


RULES_DIR = Path(__file__).resolve().parents[2] / "detection" / "rules"


@dataclass
class Rule:
    id: str
    title: str
    description: str
    level: str
    selection: dict[str, Any] = field(default_factory=dict)
    fields: list[str] = field(default_factory=list)
    falsepositives: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    source_file: str = ""

    def matches(self, event: dict[str, Any]) -> bool:
        """Return True if every selection condition matches the event."""
        if not self.selection:
            return False
        for key, expected in self.selection.items():
            actual = _get_path(event, key)
            if actual is None:
                return False
            if isinstance(expected, str) and ("*" in expected or "?" in expected):
                if not fnmatch.fnmatch(str(actual), expected):
                    return False
            elif expected != actual:
                return False
        return not self._is_falsepositive(event)

    def _is_falsepositive(self, event: dict[str, Any]) -> bool:
        for fp in self.falsepositives:
            key, _, value = fp.partition("=")
            if _get_path(event, key.strip()) == value.strip():
                return True
        return False


def _get_path(event: dict[str, Any], key: str) -> Any:
    """Support dotted paths like 'data.srcip' and simple keys."""
    cur: Any = event
    for part in key.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def load_rules(rules_dir: Path | None = None) -> list[Rule]:
    rules: list[Rule] = []
    directory = rules_dir or RULES_DIR
    if not directory.exists() or yaml is None:
        return rules
    for path in sorted(directory.glob("*.yml")) + sorted(directory.glob("*.yaml")):
        try:
            doc = yaml.safe_load(path.read_text())
        except Exception:
            continue
        if not isinstance(doc, dict):
            continue
        detection = doc.get("detection", {}) or {}
        selection = detection.get("selection", {}) or {}
        rules.append(
            Rule(
                id=str(doc.get("id", path.stem)),
                title=str(doc.get("title", path.stem)),
                description=str(doc.get("description", "")),
                level=str(doc.get("level", "medium")),
                selection=selection,
                fields=[str(f) for f in (doc.get("fields") or [])],
                falsepositives=[str(f) for f in (doc.get("falsepositives") or [])],
                tags=[str(t) for t in (doc.get("tags") or [])],
                source_file=str(path),
            )
        )
    return rules


def match_event(event: dict[str, Any], rules: list[Rule]) -> list[Rule]:
    return [r for r in rules if r.matches(event)]

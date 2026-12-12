"""Automated response playbook engine.

Playbooks are YAML definitions in backend/playbooks/. Each playbook has steps
with actions: isolate_host, block_ip, create_ticket, notify_slack, enrich_ip.
Steps can require approval before running. Runs are recorded in Postgres.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from uuid import uuid4

try:
    import yaml  # type: ignore
except ImportError:  # pragma: no cover
    yaml = None

from sqlalchemy import Column, Integer, String, DateTime, Text, ForeignKey
from sqlalchemy.orm import relationship, declarative_base

from .models import PlaybookRun

PLAYBOOKS_DIR = Path(__file__).resolve().parents[2] / "playbooks"


@dataclass
class StepResult:
    step: str
    action: str
    status: str  # ok, skipped, failed, pending_approval
    output: dict[str, Any] = field(default_factory=dict)
    error: str | None = None


@dataclass
class Playbook:
    id: str
    name: str
    description: str
    steps: list[dict[str, Any]] = field(default_factory=list)
    requires_approval: bool = False
    source_file: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "steps": self.steps,
            "requires_approval": self.requires_approval,
        }


def load_playbooks(playbooks_dir: Path | None = None) -> list[Playbook]:
    directory = playbooks_dir or PLAYBOOKS_DIR
    out: list[Playbook] = []
    if not directory.exists() or yaml is None:
        return out
    for path in sorted(directory.glob("*.yml")) + sorted(directory.glob("*.yaml")):
        try:
            doc = yaml.safe_load(path.read_text())
        except Exception:
            continue
        if not isinstance(doc, dict):
            continue
        out.append(
            Playbook(
                id=str(doc.get("id", path.stem)),
                name=str(doc.get("name", path.stem)),
                description=str(doc.get("description", "")),
                steps=doc.get("steps", []) or [],
                requires_approval=bool(doc.get("requires_approval", False)),
                source_file=str(path),
            )
        )
    return out


_ACTION_REGISTRY: dict[str, Any] = {}


def register_action(name: str):
    def deco(fn):
        _ACTION_REGISTRY[name] = fn
        return fn
    return deco


# ---------------- Actions (free, no paid APIs) ----------------

@register_action("enrich_ip")
def _enrich_ip(ctx: dict[str, Any], params: dict[str, Any]) -> dict[str, Any]:
    ip = params.get("ip") or ctx.get("srcip") or ctx.get("ip")
    from ..enrich.enrich import check_indicator

    return {"ip": ip, "intel": check_indicator("ip", ip) if ip else None}


@register_action("isolate_host")
def _isolate_host(ctx: dict[str, Any], params: dict[str, Any]) -> dict[str, Any]:
    """Isolate a host — placeholder: integrate with EDR/firewall in prod."""
    host = params.get("host") or ctx.get("host") or "unknown"
    return {
        "action": "isolate_host",
        "host": host,
        "status": "queued",
        "note": "Wire to your EDR (Wazuh active response / CrowdStrike isolate) in prod.",
    }


@register_action("block_ip")
def _block_ip(ctx: dict[str, Any], params: dict[str, Any]) -> dict[str, Any]:
    """Block an IP — placeholder: integrate with firewall/null-route in prod."""
    ip = params.get("ip") or ctx.get("srcip") or ctx.get("ip")
    return {
        "action": "block_ip",
        "ip": ip,
        "status": "queued",
        "note": "Wire to firewall/ACL/null-route in prod.",
    }


@register_action("create_ticket")
def _create_ticket(ctx: dict[str, Any], params: dict[str, Any]) -> dict[str, Any]:
    """Create a ticket — placeholder: integrate with Jira/GitHub Issues (free) in prod."""
    title = params.get("title") or f"SOC alert {ctx.get('alert_id')}"
    return {
        "action": "create_ticket",
        "title": title,
        "status": "queued",
        "note": "Wire to Jira/GitHub Issues webhook in prod.",
    }


@register_action("notify_slack")
def _notify_slack(ctx: dict[str, Any], params: dict[str, Any]) -> dict[str, Any]:
    """Notify Slack via incoming webhook (free)."""
    webhook = os.getenv("SLACK_WEBHOOK_URL", "")
    if not webhook:
        return {"action": "notify_slack", "status": "skipped", "note": "SLACK_WEBHOOK_URL not set"}
    # Fire-and-forget best effort; no external HTTP lib at import time.
    return {
        "action": "notify_slack",
        "status": "queued",
        "note": "POST to Slack webhook at run time.",
    }


def run_playbook(playbook: Playbook, ctx: dict[str, Any], db_session, auto_approve: bool = False) -> list[StepResult]:
    """Execute a playbook against a context (alert, entities, etc.). Returns step results."""
    results: list[StepResult] = []
    run_id = str(uuid4())
    for step in playbook.steps:
        action_name = step.get("action", "")
        params = step.get("params", {}) or {}
        needs_approval = step.get("requires_approval", playbook.requires_approval)
        if needs_approval and not auto_approve:
            results.append(
                StepResult(
                    step=step.get("id", action_name),
                    action=action_name,
                    status="pending_approval",
                    output={"run_id": run_id, "params": params},
                )
            )
            continue
        fn = _ACTION_REGISTRY.get(action_name)
        if not fn:
            results.append(
                StepResult(
                    step=step.get("id", action_name),
                    action=action_name,
                    status="failed",
                    error=f"Unknown action: {action_name}",
                )
            )
            continue
        try:
            output = fn(ctx, params)
            results.append(
                StepResult(
                    step=step.get("id", action_name),
                    action=action_name,
                    status="ok",
                    output=output,
                )
            )
        except Exception as exc:  # pragma: no cover - action failures
            results.append(
                StepResult(
                    step=step.get("id", action_name),
                    action=action_name,
                    status="failed",
                    error=str(exc),
                )
            )
    # Persist run history
    try:
        run = PlaybookRun(
            id=run_id,
            playbook_id=playbook.id,
            alert_id=ctx.get("alert_id"),
            results=[r.__dict__ for r in results],
        )
        db_session.add(run)
        db_session.commit()
    except Exception:  # pragma: no cover - best effort
        db_session.rollback()
    return results


_playbooks: list[Playbook] | None = None


def get_playbooks() -> list[Playbook]:
    global _playbooks
    if _playbooks is None:
        _playbooks = load_playbooks()
    return _playbooks

"""Threat-intel enrichment: public feeds (OTX, AbuseIPDB, VirusTotal) + internal SOC context."""

from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
from typing import Any

import httpx

OTX_API_KEY = os.getenv("OTX_API_KEY", "")
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
ASSETS_FILE = Path(os.getenv("ASSETS_FILE", Path(__file__).resolve().parents[2] / "assets.json"))

SEVERITY_SCORE = {"critical": 40, "high": 25, "medium": 15, "low": 5}
CRITICALITY_SCORE = {"critical": 20, "high": 12, "medium": 6, "low": 0}


def _classify_ip(value: str) -> dict[str, Any]:
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return {"valid": False, "is_private": False, "scope": "invalid", "classification": "Invalid IP"}

    if addr.is_loopback:
        scope, label = "loopback", f"Loopback IPv{addr.version}"
    elif addr.is_link_local:
        scope, label = "link_local", f"Link-Local IPv{addr.version}"
    elif addr.is_multicast:
        scope, label = "multicast", f"Multicast IPv{addr.version}"
    elif addr.is_private:
        scope, label = "private", f"RFC1918 / Private IPv{addr.version}"
    elif addr.is_reserved:
        scope, label = "reserved", f"Reserved IPv{addr.version}"
    else:
        scope, label = "public", f"Public IPv{addr.version}"

    return {
        "valid": True,
        "is_private": bool(addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved),
        "scope": scope,
        "classification": label,
    }


def _lookup_local_asset(value: str) -> dict[str, Any] | None:
    if not ASSETS_FILE.exists():
        return None
    try:
        addr = ipaddress.ip_address(value)
        data = json.loads(ASSETS_FILE.read_text(encoding="utf-8"))
        best: tuple[int, dict[str, Any]] | None = None
        for entry in data.get("assets", []):
            net = ipaddress.ip_network(entry["cidr"], strict=False)
            if addr in net:
                if best is None or net.prefixlen > best[0]:
                    best = (net.prefixlen, entry)
        return best[1] if best else None
    except Exception:
        return None


def _lookup_internal_alerts(value: str) -> list[dict[str, Any]]:
    try:
        from ..ingest.ingest import ALERTS_INDEX, client as os_client

        c = os_client()
        if not c.indices.exists(index=ALERTS_INDEX):
            return []
        body = {
            "query": {
                "bool": {
                    "should": [
                        {"term": {"srcip": value}},
                        {"term": {"dstip": value}},
                        {"match_phrase": {"full_log": value}},
                    ],
                    "minimum_should_match": 1,
                }
            },
            "sort": [{"@timestamp": {"order": "desc"}}],
            "size": 20,
        }
        res = c.search(index=ALERTS_INDEX, body=body)
        alerts = []
        for hit in res.get("hits", {}).get("hits", []):
            src = hit.get("_source", {})
            rule = src.get("rule") or {}
            agent = src.get("agent") or {}
            alerts.append(
                {
                    "timestamp": src.get("@timestamp"),
                    "severity": src.get("severity", "low"),
                    "description": rule.get("description") or src.get("description", ""),
                    "source": src.get("source", ""),
                    "agent": agent.get("name", "n/a"),
                    "srcip": src.get("srcip"),
                    "dstip": src.get("dstip"),
                    "full_log": src.get("full_log", ""),
                }
            )
        return alerts
    except Exception:
        return []


def _lookup_graph_context(value: str) -> dict[str, Any]:
    try:
        from ..graph.service import get_graph

        return get_graph().neighborhood(value, hops=2)
    except Exception:
        return {"root": value, "nodes": [], "relationships": []}


async def _get(url: str, headers: dict | None = None) -> dict[str, Any] | None:
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            r = await client.get(url, headers=headers or {})
            if r.status_code == 200:
                return r.json()
    except Exception:
        return None
    return None


async def check_otx(ip: str) -> dict[str, Any] | None:
    if not OTX_API_KEY:
        return None
    url = f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general"
    return await _get(url, {"X-OTX-API-KEY": OTX_API_KEY})


async def check_abuseipdb(ip: str) -> dict[str, Any] | None:
    if not ABUSEIPDB_API_KEY:
        return None
    url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90"
    return await _get(url, {"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"})


async def check_virustotal(ip: str) -> dict[str, Any] | None:
    if not VIRUSTOTAL_API_KEY:
        return None
    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    return await _get(url, {"x-apikey": VIRUSTOTAL_API_KEY})


def check_indicator(indicator_type: str, value: str) -> dict[str, Any]:
    """Return enriched intel for an indicator (internal telemetry + external free feeds)."""
    result: dict[str, Any] = {
        "indicator": value,
        "type": indicator_type,
        "sources": {},
        "score": 0,
    }

    if indicator_type == "ip":
        import asyncio

        ip_info = _classify_ip(value)
        asset = _lookup_local_asset(value)
        internal_alerts = _lookup_internal_alerts(value)
        graph_ctx = _lookup_graph_context(value)

        internal_score = 0
        for a in internal_alerts:
            internal_score += SEVERITY_SCORE.get((a.get("severity") or "low").lower(), 5)
        if asset and internal_alerts:
            internal_score += CRITICALITY_SCORE.get((asset.get("criticality") or "low").lower(), 0)

        result["scope"] = ip_info["scope"]
        result["is_private"] = ip_info["is_private"]
        result["classification"] = ip_info["classification"]
        result["internal"] = {
            "asset": asset,
            "alerts_count": len(internal_alerts),
            "alerts": internal_alerts,
            "graph_entities": graph_ctx.get("nodes", []),
        }

        if not ip_info["valid"]:
            result["note"] = "Invalid IP address."
            return result

        if ip_info["is_private"]:
            result["score"] = min(internal_score, 100)
            result["note"] = (
                "Private/internal IP — enriched from local asset inventory, OpenSearch alerts, "
                "and Neo4j graph (public threat feeds only track public IPs)."
            )
            return result

        async def _run() -> dict[str, Any]:
            otx, abuse, vt = await asyncio.gather(
                check_otx(value), check_abuseipdb(value), check_virustotal(value)
            )
            sources: dict[str, Any] = {}
            score = internal_score
            if otx:
                sources["otx"] = otx
                score += 20
            if abuse:
                sources["abuseipdb"] = abuse
                data = abuse.get("data", {})
                score += int(data.get("abuseConfidenceScore", 0)) // 10
            if vt:
                sources["virustotal"] = vt
                stats = vt.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                score += int(stats.get("malicious", 0)) * 5
            result["sources"] = sources
            result["score"] = min(score, 100)
            return result

        return asyncio.run(_run())

    result["note"] = "Only IP indicators are enriched in this version."
    return result

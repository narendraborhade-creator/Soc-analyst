"""Free threat-intel enrichment: MISP, AlienVault OTX, AbuseIPDB, VirusTotal (free tiers)."""

from __future__ import annotations

import os
from typing import Any

import httpx

OTX_API_KEY = os.getenv("OTX_API_KEY", "")
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")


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
    """Return enriched intel for an indicator. Free-tier sources only; keys optional."""
    result: dict[str, Any] = {
        "indicator": value,
        "type": indicator_type,
        "sources": {},
        "score": 0,
    }

    if indicator_type == "ip":
        import asyncio

        async def _run() -> dict[str, Any]:
            otx, abuse, vt = await asyncio.gather(
                check_otx(value), check_abuseipdb(value), check_virustotal(value)
            )
            sources: dict[str, Any] = {}
            score = 0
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

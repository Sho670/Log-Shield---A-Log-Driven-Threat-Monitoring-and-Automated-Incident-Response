"""
Threat intelligence aggregation, using only free-tier / free public sources:

- AbuseIPDB (free tier, requires a free API key) - abuse confidence score,
  report categories, ISP/usage type.
- AlienVault OTX (free, requires a free API key) - pulse count and tags
  (used as a proxy for "known malware / campaign" association).
- ip-api.com (free, no key required) - geolocation (country), ISP, ASN.
- URLHaus (free, requires a free Auth-Key as of abuse.ch's 2024 policy
  change - get one at https://auth.abuse.ch/) - malicious URLs hosted on
  this IP.
- NVD CVE API (free, optional key for a higher rate limit) - best-effort
  CVE lookup keyed off malware/campaign tags found above.

Every external call is wrapped in a try/except so that a missing API key,
a timeout, or a changed upstream response shape degrades that one source
gracefully rather than failing the whole lookup. Anthropic sandboxing
prevented live end-to-end testing of these specific external APIs during
development (see project README) - the parsing/aggregation logic itself is
unit-tested against mocked responses, but the live upstream response shapes
should be spot-checked after deployment in case any of these free APIs have
changed since this was written.
"""
import re
from datetime import datetime
from typing import Any, Dict, List, Optional

import httpx
from loguru import logger

from app.core.config import settings
from app.services.mitre_mapping import get_technique

TIMEOUT = httpx.Timeout(8.0)

# AbuseIPDB report category IDs -> MITRE ATT&CK technique ID.
# https://www.abuseipdb.com/categories
_ABUSEIPDB_CATEGORY_MITRE = {
    4: "T1499",    # DDoS Attack -> Endpoint Denial of Service
    5: "T1110",    # FTP Brute-Force
    14: "T1595",   # Port Scan -> Active Scanning
    15: "T1190",   # Hacking
    16: "T1190",   # SQL Injection
    18: "T1110",   # Brute-Force
    20: "T1190",   # Exploited Host
    21: "T1190",   # Web App Attack
    22: "T1110",   # SSH brute-force
}

_ABUSEIPDB_CATEGORY_NAMES = {
    1: "DNS Compromise", 2: "DNS Poisoning", 3: "Fraud Orders", 4: "DDoS Attack",
    5: "FTP Brute-Force", 6: "Ping of Death", 7: "Phishing", 8: "Fraud VoIP",
    9: "Open Proxy", 10: "Web Spam", 11: "Email Spam", 12: "Blog Spam",
    13: "VPN IP", 14: "Port Scan", 15: "Hacking", 16: "SQL Injection",
    17: "Spoofing", 18: "Brute-Force", 19: "Bad Web Bot", 20: "Exploited Host",
    21: "Web App Attack", 22: "SSH", 23: "IoT Targeted",
}


async def _geoip_lookup(client: httpx.AsyncClient, ip: str) -> Optional[Dict[str, Any]]:
    try:
        resp = await client.get(
            f"http://ip-api.com/json/{ip}",
            params={"fields": "status,country,isp,org,as,query"},
        )
        data = resp.json()
        if data.get("status") != "success":
            return None
        return {
            "country": data.get("country"),
            "isp": data.get("isp") or data.get("org"),
            "asn": data.get("as"),
        }
    except (httpx.HTTPError, ValueError):
        return None


async def _abuseipdb_lookup(client: httpx.AsyncClient, ip: str) -> Optional[Dict[str, Any]]:
    if not settings.ABUSEIPDB_API_KEY:
        logger.warning("AbuseIPDB lookup skipped for {}: no ABUSEIPDB_API_KEY configured", ip)
        return None
    try:
        resp = await client.get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": ip, "maxAgeInDays": 90},
            headers={"Key": settings.ABUSEIPDB_API_KEY, "Accept": "application/json"},
        )
        if resp.status_code != 200:
            logger.warning(
                "AbuseIPDB lookup failed for {}: HTTP {} - {}", ip, resp.status_code, resp.text[:300]
            )
            return None
        data = resp.json().get("data", {})
        category_ids: List[int] = []
        for report in data.get("reports", [])[:20]:
            category_ids.extend(report.get("categories", []))
        category_ids = sorted(set(category_ids))

        return {
            "abuse_confidence_score": data.get("abuseConfidenceScore", 0),
            "total_reports": data.get("totalReports", 0),
            "is_tor": data.get("isTor", False),
            "usage_type": data.get("usageType"),
            "domain": data.get("domain"),
            "category_ids": category_ids,
            "category_names": [_ABUSEIPDB_CATEGORY_NAMES.get(c, str(c)) for c in category_ids],
        }
    except (httpx.HTTPError, ValueError, KeyError) as exc:
        logger.warning("AbuseIPDB lookup errored for {}: {}: {}", ip, type(exc).__name__, exc)
        return None


async def _otx_lookup(client: httpx.AsyncClient, ip: str) -> Optional[Dict[str, Any]]:
    try:
        headers = {}
        if settings.ALIENVAULT_OTX_API_KEY:
            headers["X-OTX-API-KEY"] = settings.ALIENVAULT_OTX_API_KEY
        resp = await client.get(
            f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general",
            headers=headers,
        )
        if resp.status_code != 200:
            logger.warning(
                "OTX lookup failed for {}: HTTP {} - {}", ip, resp.status_code, resp.text[:300]
            )
            return None
        data = resp.json()
        pulse_info = data.get("pulse_info", {})
        pulses = pulse_info.get("pulses", [])
        tags: List[str] = []
        for pulse in pulses[:10]:
            tags.extend(pulse.get("tags", []))
        return {
            "pulse_count": pulse_info.get("count", 0),
            "tags": sorted(set(tags))[:15],
            "reputation": data.get("reputation", 0),
        }
    except (httpx.HTTPError, ValueError, KeyError) as exc:
        logger.warning("OTX lookup errored for {}: {}: {}", ip, type(exc).__name__, exc)
        return None


async def _urlhaus_lookup(client: httpx.AsyncClient, ip: str) -> Optional[Dict[str, Any]]:
    if not settings.URLHAUS_AUTH_KEY:
        logger.warning(
            "URLHaus lookup skipped for {}: no URLHAUS_AUTH_KEY configured "
            "(abuse.ch requires a free Auth-Key as of 2024 - get one at https://auth.abuse.ch/)",
            ip,
        )
        return None
    try:
        resp = await client.post(
            "https://urlhaus-api.abuse.ch/v1/host/",
            data={"host": ip},
            headers={"Auth-Key": settings.URLHAUS_AUTH_KEY},
        )
        if resp.status_code != 200:
            logger.warning(
                "URLHaus lookup failed for {}: HTTP {} - {}", ip, resp.status_code, resp.text[:300]
            )
            return None
        data = resp.json()
        if data.get("query_status") != "ok":
            return None
        urls = data.get("urls", []) or []
        threats = sorted({u.get("threat") for u in urls if u.get("threat")})
        return {
            "url_count": len(urls),
            "threats": threats,
        }
    except (httpx.HTTPError, ValueError, KeyError) as exc:
        logger.warning("URLHaus lookup errored for {}: {}: {}", ip, type(exc).__name__, exc)
        return None


async def _nvd_cve_search(client: httpx.AsyncClient, keyword: str) -> List[Dict[str, str]]:
    """Best-effort CVE lookup keyed off a malware/campaign tag. This is a
    heuristic association (tag name -> CVE keyword search), not a direct
    IP-to-CVE mapping, since CVEs describe software vulnerabilities, not
    IP addresses."""
    if not keyword:
        return []
    try:
        headers = {"apiKey": settings.NVD_API_KEY} if settings.NVD_API_KEY else {}
        resp = await client.get(
            "https://services.nvd.nist.gov/rest/json/cves/2.0",
            params={"keywordSearch": keyword, "resultsPerPage": 5},
            headers=headers,
        )
        if resp.status_code != 200:
            return []
        data = resp.json()
        results = []
        for item in data.get("vulnerabilities", [])[:5]:
            cve = item.get("cve", {})
            descriptions = cve.get("descriptions", [])
            desc_text = next((d["value"] for d in descriptions if d.get("lang") == "en"), "")
            results.append({"id": cve.get("id", ""), "description": desc_text[:200]})
        return results
    except (httpx.HTTPError, ValueError, KeyError) as exc:
        logger.warning("NVD keyword CVE search errored for '{}': {}: {}", keyword, type(exc).__name__, exc)
        return []


async def _nvd_cve_lookup_by_id(client: httpx.AsyncClient, cve_id: str) -> List[Dict[str, str]]:
    """Direct lookup by exact CVE ID (used when a malware/campaign tag IS a
    CVE ID, e.g. 'cve-2021-44228' for Log4Shell) - more precise than a fuzzy
    keyword search."""
    try:
        headers = {"apiKey": settings.NVD_API_KEY} if settings.NVD_API_KEY else {}
        resp = await client.get(
            "https://services.nvd.nist.gov/rest/json/cves/2.0",
            params={"cveId": cve_id.upper()},
            headers=headers,
        )
        if resp.status_code != 200:
            return []
        data = resp.json()
        results = []
        for item in data.get("vulnerabilities", [])[:5]:
            cve = item.get("cve", {})
            descriptions = cve.get("descriptions", [])
            desc_text = next((d["value"] for d in descriptions if d.get("lang") == "en"), "")
            results.append({"id": cve.get("id", ""), "description": desc_text[:200]})
        return results
    except (httpx.HTTPError, ValueError, KeyError) as exc:
        logger.warning("NVD direct CVE lookup errored for {}: {}: {}", cve_id, type(exc).__name__, exc)
        return []


def _compute_reputation_score(abuseipdb: Optional[dict], otx: Optional[dict], urlhaus: Optional[dict]) -> int:
    """Combine available signals into a single 0-100 reputation score
    (higher = more malicious). Falls back gracefully when sources are
    unavailable (e.g. no API key configured)."""
    signals = []
    if abuseipdb:
        signals.append(abuseipdb.get("abuse_confidence_score", 0))
    if otx:
        pulse_count = otx.get("pulse_count", 0)
        signals.append(min(100, pulse_count * 10))
    if urlhaus:
        signals.append(100 if urlhaus.get("url_count", 0) > 0 else 0)
    if not signals:
        return 0
    return int(round(sum(signals) / len(signals)))


async def lookup_ip(ip: str) -> Dict[str, Any]:
    """Query all available free threat-intel sources for the given IP and
    return an aggregated result. Missing API keys or upstream failures
    degrade individual sources rather than failing the whole lookup."""
    async with httpx.AsyncClient(timeout=TIMEOUT) as client:
        geoip, abuseipdb, otx, urlhaus = await _gather(client, ip)

    known_malware: List[str] = []
    related_mitre: List[Dict[str, str]] = []
    sources_used: List[str] = ["ip-api.com"] if geoip else []

    if abuseipdb:
        sources_used.append("AbuseIPDB")
        known_malware.extend(abuseipdb.get("category_names", []))
        seen_mitre_ids = set()
        for cat_id in abuseipdb.get("category_ids", []):
            mitre_id = _ABUSEIPDB_CATEGORY_MITRE.get(cat_id)
            if mitre_id and mitre_id not in seen_mitre_ids:
                technique = get_technique(mitre_id)
                if technique:
                    seen_mitre_ids.add(mitre_id)
                    related_mitre.append({"id": mitre_id, "name": technique["name"]})

    if otx:
        sources_used.append("AlienVault OTX")
        known_malware.extend(otx.get("tags", []))

    if urlhaus and urlhaus.get("url_count", 0) > 0:
        sources_used.append("URLHaus")
        known_malware.extend(urlhaus.get("threats", []))

    known_malware = sorted(set(known_malware))[:20]

    related_cves: List[Dict[str, str]] = []
    if known_malware:
        cve_id_pattern = re.compile(r"^cve-\d{4}-\d{4,}$", re.IGNORECASE)
        cve_tag = next((tag for tag in known_malware if cve_id_pattern.match(tag)), None)

        async with httpx.AsyncClient(timeout=TIMEOUT) as client:
            if cve_tag:
                related_cves = await _nvd_cve_lookup_by_id(client, cve_tag)
            else:
                related_cves = await _nvd_cve_search(client, known_malware[0])
        if related_cves:
            sources_used.append("NVD CVE API")

    reputation_score = _compute_reputation_score(abuseipdb, otx, urlhaus)
    is_blacklisted = reputation_score >= 50

    return {
        "ip_address": ip,
        "country": geoip.get("country") if geoip else None,
        "isp": geoip.get("isp") if geoip else None,
        "asn": geoip.get("asn") if geoip else None,
        "reputation_score": reputation_score,
        "is_blacklisted": is_blacklisted,
        "known_malware": known_malware,
        "related_cves": related_cves,
        "related_mitre_techniques": related_mitre,
        "source": ", ".join(sources_used) if sources_used else "no sources available",
        "last_checked": datetime.utcnow(),
        "raw": {
            "abuseipdb": abuseipdb,
            "otx": otx,
            "urlhaus": urlhaus,
        },
    }


async def _gather(client: httpx.AsyncClient, ip: str):
    import asyncio

    return await asyncio.gather(
        _geoip_lookup(client, ip),
        _abuseipdb_lookup(client, ip),
        _otx_lookup(client, ip),
        _urlhaus_lookup(client, ip),
    )

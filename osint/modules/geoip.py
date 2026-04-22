"""
osint/modules/geoip.py — Geolocalização e ASN (ipinfo.io com fallback ipwho.is)
"""

from __future__ import annotations

import socket

from osint.config import Config
from osint.models import GeoIPResult, OSINTReport, Target
from osint.utils.http_client import safe_get_json

CDN_SIGNATURES: dict[str, str] = {
    "cloudflare": "CDN Cloudflare — IP real pode estar oculto",
    "akamai":     "CDN Akamai — IP real pode estar oculto",
    "fastly":     "CDN Fastly — IP real pode estar oculto",
    "amazon":     "AWS — Hospedagem em nuvem",
    "google":     "Google Cloud — Hospedagem em nuvem",
    "microsoft":  "Azure — Hospedagem em nuvem",
}


async def run(target: Target, config: Config, report: OSINTReport) -> GeoIPResult:
    result = GeoIPResult()

    # Resolve IP
    ip = target.value
    if target.type.value == "domain":
        if report.domain and report.domain.ip:
            ip = report.domain.ip
        else:
            try:
                ip = socket.gethostbyname(target.value)
            except Exception:
                return result

    result.ip = ip

    # ipinfo.io
    data = await safe_get_json(f"https://ipinfo.io/{ip}/json", timeout=config.timeout)

    if not data:
        # Fallback: ipwho.is
        data = await safe_get_json(f"http://ipwho.is/{ip}", timeout=config.timeout)

    if data:
        result.hostname     = data.get("hostname") or data.get("ip")
        result.city         = data.get("city")
        result.region       = data.get("region")
        result.country      = data.get("country")
        result.country_code = data.get("country_code") or data.get("country")
        result.org          = data.get("org")
        result.asn          = data.get("asn") or (data.get("connection", {}) or {}).get("asn")
        result.timezone     = data.get("timezone") if isinstance(data.get("timezone"), str) \
                              else (data.get("timezone") or {}).get("id")
        result.loc          = data.get("loc")

        if result.loc:
            lat, lon = result.loc.split(",")
            result.maps_url = f"https://www.google.com/maps/@{lat},{lon},12z"

        # Detecta infraestrutura
        org_lower = (result.org or "").lower()
        for keyword, label in CDN_SIGNATURES.items():
            if keyword in org_lower:
                result.infrastructure = label
                break

    return result

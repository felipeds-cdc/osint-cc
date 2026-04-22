"""
osint/modules/shodan.py — Integração com Shodan API
Requer: SHODAN_API_KEY ou --shodan-key
"""

from __future__ import annotations

import socket

from osint.config import Config
from osint.models import OSINTReport, ShodanResult, Target


async def run(target: Target, config: Config, report: OSINTReport) -> ShodanResult:
    result = ShodanResult()

    if not config.shodan_key:
        return result

    try:
        import shodan  # type: ignore
    except ImportError:
        return result

    # Resolve IP se necessário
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

    try:
        api  = shodan.Shodan(config.shodan_key)
        host = api.host(ip)

        result.hostnames = host.get("hostnames", [])
        result.ports     = host.get("ports", [])
        result.org       = host.get("org")
        result.os        = host.get("os")
        result.vulns     = list(host.get("vulns", {}).keys())

        # Banners dos serviços
        for item in host.get("data", [])[:10]:  # limita a 10
            banner = {
                "port":      item.get("port"),
                "transport": item.get("transport"),
                "product":   item.get("product"),
                "version":   item.get("version"),
                "banner":    (item.get("data") or "")[:200],
            }
            result.banners.append({k: v for k, v in banner.items() if v})

    except Exception:
        pass

    return result

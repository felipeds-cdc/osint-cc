"""
osint/modules/dns.py — Enumeração DNS completa com dnspython
"""

from __future__ import annotations

import asyncio

import dns.asyncresolver
import dns.exception

from osint.config import Config
from osint.models import DNSResult, OSINTReport, Target

RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA", "PTR"]


async def _query(resolver: dns.asyncresolver.Resolver, domain: str, rtype: str) -> list[str]:
    try:
        answers = await resolver.resolve(domain, rtype, raise_on_no_answer=False)
        return [r.to_text() for r in answers]
    except (dns.exception.DNSException, Exception):
        return []


async def run(target: Target, config: Config, report: OSINTReport) -> DNSResult:
    resolver = dns.asyncresolver.Resolver()
    resolver.timeout  = config.timeout
    resolver.lifetime = config.timeout

    tasks = {
        rtype: _query(resolver, target.value, rtype)
        for rtype in RECORD_TYPES
    }

    results: dict[str, list[str]] = {}
    for rtype, coro in tasks.items():
        records = await coro
        if records:
            results[rtype] = records

    # Zone transfer attempt (AXFR) nos nameservers
    axfr_results: list[str] = []
    ns_list = results.get("NS", [])
    for ns in ns_list[:3]:  # testa nos primeiros 3 NS
        try:
            z = dns.zone.from_xfr(dns.query.xfr(ns.rstrip("."), target.value, timeout=5))
            for name in z.nodes.keys():
                axfr_results.append(str(name))
        except Exception:
            pass

    if axfr_results:
        results["AXFR"] = axfr_results

    return DNSResult(records=results)

"""
osint/modules/domain.py — Resolução de domínio e WHOIS
"""

from __future__ import annotations

import socket
from typing import Any

import whois  # python-whois

from osint.config import Config
from osint.models import DomainResult, OSINTReport, Target


async def run(target: Target, config: Config, report: OSINTReport) -> DomainResult:
    result = DomainResult(domain=target.value)

    # Resolve IP
    try:
        ip = socket.gethostbyname(target.value)
        result.ip = ip
    except socket.gaierror:
        return result

    # Reverse DNS
    try:
        result.reverse_dns = socket.gethostbyaddr(ip)[0]
    except Exception:
        pass

    # WHOIS
    try:
        w = whois.whois(target.value)
        clean: dict[str, Any] = {}
        fields = [
            "registrar", "creation_date", "expiration_date",
            "updated_date", "registrant", "org", "country",
            "name_servers", "emails", "status",
        ]
        for f in fields:
            val = getattr(w, f, None)
            if val:
                # Converte datetime para string para serializabilidade
                if hasattr(val, "isoformat"):
                    val = val.isoformat()
                elif isinstance(val, list):
                    val = [str(v) for v in val]
                clean[f] = val
        result.whois = clean
    except Exception:
        pass

    return result

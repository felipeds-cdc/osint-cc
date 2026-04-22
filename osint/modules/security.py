"""
osint/modules/security.py — Verificações de segurança DNS (SPF, DMARC, DKIM) e HTTPS
"""

from __future__ import annotations

import dns.asyncresolver
import dns.exception

from osint.config import Config
from osint.models import OSINTReport, SecurityResult, Target
from osint.utils.http_client import safe_get


async def _txt_query(domain: str, timeout: int) -> list[str]:
    resolver          = dns.asyncresolver.Resolver()
    resolver.timeout  = timeout
    resolver.lifetime = timeout
    try:
        answers = await resolver.resolve(domain, "TXT", raise_on_no_answer=False)
        return [r.to_text() for r in answers]
    except Exception:
        return []


async def run(target: Target, config: Config, report: OSINTReport) -> SecurityResult:
    result = SecurityResult()
    issues: list[str] = []

    # SPF
    txts = await _txt_query(target.value, config.timeout)
    spf_records = [t for t in txts if "v=spf1" in t.lower()]
    if spf_records:
        result.spf = spf_records[0]
    else:
        issues.append("SPF ausente — vulnerável a email spoofing")

    # DMARC
    dmarc_txts = await _txt_query(f"_dmarc.{target.value}", config.timeout)
    dmarc = [t for t in dmarc_txts if "v=dmarc1" in t.lower()]
    if dmarc:
        result.dmarc = dmarc[0]
    else:
        issues.append("DMARC ausente — sem política de rejeição de spoofing")

    # DKIM (selector padrão)
    for selector in ["default", "google", "mail", "dkim", "k1"]:
        dkim_txts = await _txt_query(f"{selector}._domainkey.{target.value}", config.timeout)
        dkim = [t for t in dkim_txts if "v=dkim1" in t.lower() or "p=" in t.lower()]
        if dkim:
            result.dkim = f"{selector}: {dkim[0][:80]}"
            break
    if not result.dkim:
        issues.append("DKIM ausente nos selectors testados")

    # HTTPS
    resp = await safe_get(f"https://{target.value}", timeout=config.timeout)
    if resp and resp.status_code < 500:
        result.https = True
    else:
        issues.append("HTTPS indisponível ou certificado inválido")

    # HTTP security headers (reusa dados do módulo http se disponível)
    if report.http:
        absent = [
            h for h, v in report.http.security_headers.items()
            if v == "AUSENTE"
        ]
        for h in absent:
            issues.append(f"Header de segurança ausente: {h}")

    result.issues = issues
    result.score  = (
        0 if len(issues) == 0 else
        1 if len(issues) <= 3 else
        2
    )

    return result

"""
osint/modules/emails.py — Coleta de emails via WHOIS e padrões corporativos
"""

from __future__ import annotations

import re

from osint.config import Config
from osint.models import EmailResult, OSINTReport, Target

EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")

CORPORATE_PREFIXES = [
    "contato", "contact", "admin", "suporte", "support",
    "rh", "hr", "ti", "it", "security", "abuse",
    "postmaster", "webmaster", "info", "financeiro",
    "noc", "soc", "ciso", "cto", "ceo",
]


async def run(target: Target, config: Config, report: OSINTReport) -> EmailResult:
    result = EmailResult()

    # Padrões corporativos
    result.patterns = [f"{p}@{target.value}" for p in CORPORATE_PREFIXES]

    # Extrai emails do WHOIS já coletado
    if report.domain and report.domain.whois:
        whois_str = str(report.domain.whois)
        found = EMAIL_RE.findall(whois_str)
        result.whois_emails = list(set(found))

    # Extrai emails dos arquivos expostos (preenchido pelo módulo files)
    if report.files:
        for f in report.files.exposed:
            result.found_in_files.extend(f.emails)

    return result

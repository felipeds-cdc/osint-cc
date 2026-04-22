"""
osint/modules/crtsh.py — Certificate Transparency via crt.sh
Descobre subdomínios registrados em CT logs sem fazer requisições ao alvo
"""

from __future__ import annotations

from osint.config import Config
from osint.models import CRTShResult, OSINTReport, Target
from osint.utils.http_client import safe_get_json


async def run(target: Target, config: Config, report: OSINTReport) -> CRTShResult:
    result = CRTShResult()

    url  = f"https://crt.sh/?q=%.{target.value}&output=json"
    data = await safe_get_json(url, timeout=config.timeout)

    if not data or not isinstance(data, list):
        return result

    seen: set[str] = set()
    for entry in data:
        name_value = entry.get("name_value", "")
        for name in name_value.splitlines():
            name = name.strip().lower().lstrip("*.")
            if name and target.value in name:
                seen.add(name)

    result.subdomains = sorted(seen)
    result.total      = len(seen)
    return result

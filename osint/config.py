"""
osint/config.py — Configuração central da ferramenta
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Optional


class OutputFormat(str, Enum):
    JSON = "json"
    MD   = "md"
    TXT  = "txt"
    ALL  = "all"


# Módulos disponíveis e seus aliases
ALL_MODULES: list[str] = [
    "domain",
    "dns",
    "subdomains",
    "http",
    "emails",
    "geoip",
    "files",
    "social",
    "security",
    "ssl",
    "phone",
    "username",
    "shodan",
    "crtsh",
]

# Módulos que exigem API key externa
REQUIRES_KEY: dict[str, str] = {
    "shodan": "shodan_key",
    "hibp":   "hibp_key",
}

# Módulos padrão (sem flags especiais) para alvo do tipo domínio/IP
DEFAULT_MODULES_DOMAIN: list[str] = [
    "domain", "dns", "subdomains", "http",
    "emails", "geoip", "files", "social",
    "security", "ssl", "crtsh",
]

DEFAULT_MODULES_IP: list[str] = [
    "geoip",
]

DEFAULT_MODULES_PHONE: list[str] = [
    "phone",
]

DEFAULT_MODULES_USERNAME: list[str] = [
    "username",
]


@dataclass
class Config:
    # Seleção de módulos
    modules:       Optional[list[str]] = None   # None = usar defaults por tipo de alvo
    exclude:       list[str]           = field(default_factory=list)

    # Saída
    output_dir:    Path                = field(default_factory=lambda: Path("./reports"))
    output_format: OutputFormat        = OutputFormat.ALL

    # Wordlist para subdomínios
    wordlist:      Optional[Path]      = None

    # Performance
    threads:       int                 = 100
    timeout:       int                 = 10

    # API Keys
    shodan_key:    Optional[str]       = None
    hibp_key:      Optional[str]       = None

    # Logging
    quiet:         bool                = False
    verbose:       bool                = False

    def resolve_modules(self, target_type: str) -> list[str]:
        """Retorna lista final de módulos a executar para o tipo de alvo."""
        defaults = {
            "domain":   DEFAULT_MODULES_DOMAIN,
            "ip":       DEFAULT_MODULES_IP,
            "phone":    DEFAULT_MODULES_PHONE,
            "username": DEFAULT_MODULES_USERNAME,
        }

        base = self.modules if self.modules else defaults.get(target_type, DEFAULT_MODULES_DOMAIN)

        # Filtra módulos que precisam de key mas não têm
        filtered: list[str] = []
        for mod in base:
            if mod in REQUIRES_KEY:
                key_attr = REQUIRES_KEY[mod]
                if not getattr(self, key_attr, None):
                    continue
            filtered.append(mod)

        # Aplica exclusões
        return [m for m in filtered if m not in self.exclude]

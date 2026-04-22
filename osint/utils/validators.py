"""
osint/utils/validators.py — Validação e parsing de alvos
"""

from __future__ import annotations

import ipaddress
import re

import tldextract

from osint.models import Target, TargetType


def parse_target(raw: str) -> Target:
    """
    Detecta automaticamente o tipo do alvo:
      - Número de telefone (começa com +)
      - Endereço IP (IPv4 ou IPv6)
      - Domínio

    Retorna um Target validado ou lança ValueError.
    """
    value = raw.strip().rstrip("/")

    # Remove protocolo se presente
    for proto in ("https://", "http://"):
        if value.lower().startswith(proto):
            value = value[len(proto):]

    # Telefone — começa com +
    if value.startswith("+"):
        return Target(value=value, type=TargetType.PHONE)

    # IP address
    try:
        ipaddress.ip_address(value)
        return Target(value=value, type=TargetType.IP)
    except ValueError:
        pass

    # Domínio
    ext = tldextract.extract(value)
    if ext.domain and ext.suffix:
        return Target(value=value.lower(), type=TargetType.DOMAIN)

    # Fallback: username (sem ponto, sem espaço)
    if re.match(r"^[a-zA-Z0-9_.\-]+$", value) and "." not in value:
        return Target(value=value, type=TargetType.USERNAME)

    raise ValueError(
        f"Não foi possível determinar o tipo do alvo: '{raw}'. "
        "Use domínio, IP, +número ou @username."
    )


def sanitize_domain(domain: str) -> str:
    """Remove www. e trailing slash de um domínio."""
    domain = domain.lower().strip()
    if domain.startswith("www."):
        domain = domain[4:]
    return domain.rstrip("/")


def is_private_ip(ip: str) -> bool:
    """Retorna True se o IP for privado/loopback."""
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False

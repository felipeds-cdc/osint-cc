"""
osint/modules/subdomains.py — Força bruta de subdomínios com aiodns (async)
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import aiodns

from osint.config import Config
from osint.models import OSINTReport, SubdomainResult, Target

# Wordlist embutida — usada quando --wordlist não é fornecida
BUILTIN_WORDLIST: list[str] = [
    # Infraestrutura
    "www", "mail", "ftp", "smtp", "pop", "imap", "webmail",
    "mx", "ns1", "ns2", "ns3", "dns", "vpn", "remote", "gateway",
    # Administração
    "admin", "administrator", "portal", "painel", "cpanel",
    "plesk", "whm", "dashboard", "manage", "management", "backoffice",
    # Ambientes
    "dev", "development", "staging", "homolog", "uat", "hml",
    "test", "testing", "beta", "alpha", "sandbox", "pre", "preprod",
    # Aplicações
    "api", "api2", "api-v1", "api-v2", "app", "mobile", "ws",
    "web", "cdn", "static", "media", "assets", "upload", "files",
    "download", "img", "images", "video", "stream",
    # Serviços internos
    "intranet", "internal", "corp", "corporate", "office",
    "git", "gitlab", "bitbucket", "jenkins", "jira", "confluence",
    "kibana", "grafana", "prometheus", "monitor", "nagios", "zabbix",
    "sonar", "nexus", "artifactory", "vault",
    # Banco de dados (expostos indevidamente)
    "db", "database", "mysql", "pgsql", "postgres", "redis", "mongo",
    "elastic", "solr", "cassandra",
    # Segurança
    "secure", "security", "auth", "login", "sso", "oauth", "ldap",
    "vpn2", "proxy", "firewall",
    # E-commerce
    "shop", "store", "loja", "pay", "payment", "checkout", "cart",
    # Conteúdo
    "blog", "news", "forum", "support", "help", "docs", "wiki",
    "kb", "status", "uptime",
    # Cloud / DevOps
    "k8s", "kubernetes", "docker", "rancher", "consul", "nomad",
    # Email
    "autodiscover", "autoconfig", "mail2", "smtp2", "pop3",
]


async def _resolve(resolver: aiodns.DNSResolver, host: str) -> tuple[str, str] | None:
    try:
        result = await resolver.gethostbyname(host, 4)
        addresses = result.addresses
        if addresses:
            return host, addresses[0]
    except Exception:
        pass
    return None


async def run(target: Target, config: Config, report: OSINTReport) -> SubdomainResult:
    # Carrega wordlist
    if config.wordlist and Path(config.wordlist).exists():
        words = Path(config.wordlist).read_text().splitlines()
        words = [w.strip() for w in words if w.strip() and not w.startswith("#")]
    else:
        words = BUILTIN_WORDLIST

    # Monta lista de hosts
    hosts = [f"{sub}.{target.value}" for sub in words]

    resolver = aiodns.DNSResolver(timeout=3)
    semaphore = asyncio.Semaphore(config.threads)

    async def bounded_resolve(host: str) -> tuple[str, str] | None:
        async with semaphore:
            return await _resolve(resolver, host)

    tasks   = [bounded_resolve(h) for h in hosts]
    results = await asyncio.gather(*tasks, return_exceptions=True)

    found: list[dict[str, str]] = []
    for r in results:
        if r and isinstance(r, tuple):
            host, ip = r
            found.append({"host": host, "ip": ip})

    return SubdomainResult(found=found, total=len(found))

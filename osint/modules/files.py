"""
osint/modules/files.py — Scanner de arquivos e caminhos sensíveis expostos
"""

from __future__ import annotations

import asyncio
import re

from osint.config import Config
from osint.models import ExposedFile, FilesResult, OSINTReport, Target
from osint.utils.http_client import get_client

EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")

SENSITIVE_PATHS: list[str] = [
    # Padrão
    "/robots.txt", "/sitemap.xml", "/.well-known/security.txt",
    "/crossdomain.xml", "/humans.txt",
    # Git/VCS
    "/.git/config", "/.git/HEAD", "/.svn/entries",
    "/.hg/hgrc", "/.bzr/branch/format",
    # Config/Env
    "/.env", "/.env.local", "/.env.production", "/.env.backup",
    "/config.php.bak", "/wp-config.php.bak", "/database.yml",
    "/config/database.yml", "/settings.py", "/local_settings.py",
    # Backups
    "/backup.zip", "/backup.tar.gz", "/dump.sql", "/db.sql",
    "/database.sql", "/backup.sql", "/site.zip",
    # Debug/Info
    "/phpinfo.php", "/info.php", "/test.php", "/php.php",
    "/.DS_Store", "/thumbs.db",
    # Admin
    "/admin/", "/administrator/", "/wp-admin/",
    "/phpmyadmin/", "/adminer.php",
    # Changelog/Readme
    "/CHANGELOG.md", "/README.md", "/readme.txt",
    "/INSTALL.md", "/UPGRADE.md", "/VERSION",
    # Cloud/DevOps
    "/.aws/credentials", "/docker-compose.yml",
    "/Dockerfile", "/Makefile", "/.travis.yml",
    "/.circleci/config.yml", "/Jenkinsfile",
    # Package files
    "/composer.json", "/package.json", "/yarn.lock",
    "/Gemfile", "/requirements.txt", "/Pipfile",
]


async def _check_path(
    client,
    domain: str,
    path: str,
    timeout: int,
) -> ExposedFile | None:
    for proto in ["https", "http"]:
        url = f"{proto}://{domain}{path}"
        try:
            resp = await client.get(url)
            if resp.status_code == 200:
                size   = resp.headers.get("content-length", "?")
                emails = []
                ctype  = resp.headers.get("content-type", "")
                if "text" in ctype:
                    try:
                        body   = resp.text[:20_000]
                        emails = list(set(EMAIL_RE.findall(body)))
                    except Exception:
                        pass
                return ExposedFile(
                    url=url,
                    status_code=200,
                    size=size,
                    emails=emails,
                )
            return None
        except Exception:
            continue
    return None


async def run(target: Target, config: Config, report: OSINTReport) -> FilesResult:
    result  = FilesResult()
    sem     = asyncio.Semaphore(config.threads)

    async def bounded(path: str) -> ExposedFile | None:
        async with sem:
            async with get_client(config.timeout) as client:
                return await _check_path(client, target.value, path, config.timeout)

    checks  = await asyncio.gather(*[bounded(p) for p in SENSITIVE_PATHS], return_exceptions=True)
    result.exposed = [r for r in checks if r and isinstance(r, ExposedFile)]
    return result

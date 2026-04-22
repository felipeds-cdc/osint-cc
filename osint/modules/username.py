"""
osint/modules/username.py — Username enumeration com verificação de conteúdo
"""

from __future__ import annotations

import asyncio

import httpx

from osint.config import Config
from osint.models import OSINTReport, Target, UsernameResult
from osint.utils.http_client import get_client

# Plataformas com URL template e strings que indicam perfil INEXISTENTE no body
PLATFORMS: list[dict] = [
    {"name": "GitHub",        "url": "https://github.com/{}",                 "not_found": ["Not Found"]},
    {"name": "Twitter/X",     "url": "https://twitter.com/{}",                "not_found": ["This account doesn't exist"]},
    {"name": "Instagram",     "url": "https://instagram.com/{}",              "not_found": ["Sorry, this page"]},
    {"name": "LinkedIn",      "url": "https://linkedin.com/in/{}",            "not_found": ["Page not found"]},
    {"name": "TikTok",        "url": "https://tiktok.com/@{}",                "not_found": ["Couldn't find this account"]},
    {"name": "Reddit",        "url": "https://reddit.com/user/{}",            "not_found": ["page not found", "Sorry"]},
    {"name": "Pinterest",     "url": "https://pinterest.com/{}",              "not_found": ["Sorry! We couldn't find"]},
    {"name": "Medium",        "url": "https://medium.com/@{}",                "not_found": ["page not found"]},
    {"name": "Twitch",        "url": "https://twitch.tv/{}",                  "not_found": ["Sorry. Unless you"]},
    {"name": "YouTube",       "url": "https://youtube.com/@{}",               "not_found": ["404"]},
    {"name": "SoundCloud",    "url": "https://soundcloud.com/{}",             "not_found": ["We can't find"]},
    {"name": "Telegram",      "url": "https://t.me/{}",                       "not_found": ["If you have Telegram"]},
    {"name": "Dribbble",      "url": "https://dribbble.com/{}",               "not_found": ["Whoops"]},
    {"name": "Behance",       "url": "https://behance.net/{}",                "not_found": ["Page Not Found"]},
    {"name": "GitLab",        "url": "https://gitlab.com/{}",                 "not_found": ["404"]},
    {"name": "HackerOne",     "url": "https://hackerone.com/{}",              "not_found": ["Page not found"]},
    {"name": "Keybase",       "url": "https://keybase.io/{}",                 "not_found": ["Page not found"]},
    {"name": "Pastebin",      "url": "https://pastebin.com/u/{}",             "not_found": ["Not Found"]},
    {"name": "DockerHub",     "url": "https://hub.docker.com/u/{}",           "not_found": ["Page Not Found"]},
    {"name": "npm",           "url": "https://npmjs.com/~{}",                 "not_found": ["Not found"]},
    {"name": "PyPI",          "url": "https://pypi.org/user/{}",              "not_found": ["404"]},
    {"name": "Snapchat",      "url": "https://snapchat.com/add/{}",           "not_found": ["Sorry"]},
    {"name": "Quora",         "url": "https://quora.com/profile/{}",          "not_found": ["Page Not Found"]},
    {"name": "Flickr",        "url": "https://flickr.com/people/{}",          "not_found": ["Page Not Found"]},
    {"name": "ProductHunt",   "url": "https://producthunt.com/@{}",           "not_found": ["404"]},
]


async def _check(
    client: httpx.AsyncClient,
    platform: dict,
    username: str,
) -> tuple[str, str | None]:
    """Retorna (platform_name, url_se_encontrado | None)."""
    url = platform["url"].format(username)
    try:
        resp = await client.get(url)
        if resp.status_code == 404:
            return platform["name"], None
        if resp.status_code == 200:
            body = resp.text[:5000].lower()
            for marker in platform.get("not_found", []):
                if marker.lower() in body:
                    return platform["name"], None
            return platform["name"], url
    except Exception:
        pass
    return platform["name"], None


async def run(target: Target, config: Config, report: OSINTReport) -> UsernameResult:
    username = target.value.lstrip("@")
    result   = UsernameResult(username=username)
    sem      = asyncio.Semaphore(min(config.threads, 15))

    async def bounded(platform: dict) -> tuple[str, str | None]:
        async with sem:
            async with get_client(config.timeout) as client:
                return await _check(client, platform, username)

    checks = await asyncio.gather(*[bounded(p) for p in PLATFORMS], return_exceptions=True)

    for item in checks:
        if isinstance(item, tuple):
            name, url = item
            if url:
                result.found[name] = url
            else:
                result.not_found.append(name)

    return result

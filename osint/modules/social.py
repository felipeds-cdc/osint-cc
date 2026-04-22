"""
osint/modules/social.py — Presença em redes sociais e Google Dorks
"""

from __future__ import annotations

import tldextract

from osint.config import Config
from osint.models import OSINTReport, SocialResult, Target

PLATFORMS: dict[str, str] = {
    "LinkedIn":    "https://linkedin.com/company/{}",
    "GitHub":      "https://github.com/{}",
    "Twitter/X":   "https://twitter.com/{}",
    "Instagram":   "https://instagram.com/{}",
    "Facebook":    "https://facebook.com/{}",
    "YouTube":     "https://youtube.com/@{}",
    "TikTok":      "https://tiktok.com/@{}",
    "Pinterest":   "https://pinterest.com/{}",
    "Medium":      "https://medium.com/@{}",
    "Crunchbase":  "https://crunchbase.com/organization/{}",
    "Reddit":      "https://reddit.com/r/{}",
    "Glassdoor":   "https://glassdoor.com/Overview/Working-at-{}-EI.htm",
}


def _build_dorks(domain: str, name: str) -> list[str]:
    return [
        f'site:linkedin.com "{domain}"',
        f'site:linkedin.com/in "{name}"',
        f'"@{domain}" filetype:pdf',
        f'site:{domain} filetype:pdf',
        f'site:{domain} filetype:xls OR filetype:xlsx',
        f'site:{domain} inurl:admin',
        f'site:{domain} intitle:"index of"',
        f'"{domain}" "senha" OR "password" OR "leak" OR "vazamento"',
        f'"{domain}" site:pastebin.com OR site:paste.ee',
        f'"{domain}" site:github.com',
        f'site:{domain} ext:log OR ext:bak OR ext:old',
        f'intext:"@{domain}" site:linkedin.com',
        f'"{name}" "email" site:linkedin.com',
    ]


async def run(target: Target, config: Config, report: OSINTReport) -> SocialResult:
    ext  = tldextract.extract(target.value)
    name = ext.domain  # ex: "exemplo" de "exemplo.com.br"

    profiles = {platform: url.format(name) for platform, url in PLATFORMS.items()}
    dorks    = _build_dorks(target.value, name)

    return SocialResult(profiles=profiles, dorks=dorks)

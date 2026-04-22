"""
osint/modules/http.py — Headers HTTP, fingerprinting de tecnologias e cookies
"""

from __future__ import annotations

import re

import httpx

from osint.config import Config
from osint.models import HTTPResult, OSINTReport, Target
from osint.utils.http_client import get_client

TECH_HEADERS = [
    "Server", "X-Powered-By", "X-Generator", "X-Drupal-Cache",
    "X-WordPress", "X-Shopify-Stage", "X-Magento-Vary",
    "X-AspNet-Version", "X-AspNetMvc-Version",
]

SECURITY_HEADERS = [
    "X-Frame-Options",
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-XSS-Protection",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
    "Cross-Origin-Opener-Policy",
    "Cross-Origin-Resource-Policy",
]

# Padrões para detectar tecnologias no body/headers
TECH_PATTERNS: dict[str, list[str]] = {
    "WordPress":    ["wp-content", "wp-includes", "WordPress"],
    "Joomla":       ["Joomla!", "/components/com_"],
    "Drupal":       ["Drupal", "drupal.js"],
    "Laravel":      ["laravel_session", "XSRF-TOKEN"],
    "Django":       ["csrfmiddlewaretoken", "django"],
    "React":        ["__react", "react-dom"],
    "Vue.js":       ["__vue__", "vue.js"],
    "Angular":      ["ng-version", "angular.js"],
    "Next.js":      ["__NEXT_DATA__", "_next/"],
    "Nginx":        ["nginx"],
    "Apache":       ["Apache"],
    "Cloudflare":   ["cf-ray", "cloudflare"],
    "Varnish":      ["X-Varnish", "Via: varnish"],
}


async def run(target: Target, config: Config, report: OSINTReport) -> HTTPResult:
    result = HTTPResult()

    for proto in ["https", "http"]:
        url = f"{proto}://{target.value}"
        try:
            async with get_client(config.timeout) as client:
                resp = await client.get(url)

            result.url         = str(resp.url)
            result.status_code = resp.status_code

            # Redirect chain
            result.redirect_chain = [str(r.url) for r in resp.history]

            # Tech headers
            for h in TECH_HEADERS:
                v = resp.headers.get(h)
                if v:
                    result.tech_headers[h] = v
                    if h == "Server":
                        result.server = v

            # Security headers
            for h in SECURITY_HEADERS:
                v = resp.headers.get(h)
                result.security_headers[h] = v if v else "AUSENTE"

            # Cookies
            for cookie in resp.cookies.items():
                name, val = cookie
                result.cookies.append(f"{name}={val[:30]}...")
                header_val = resp.headers.get("set-cookie", "")
                issues = []
                if "httponly" not in header_val.lower():
                    issues.append(f"{name}: HttpOnly ausente")
                if "secure" not in header_val.lower():
                    issues.append(f"{name}: Secure ausente")
                if "samesite" not in header_val.lower():
                    issues.append(f"{name}: SameSite ausente")
                result.cookie_issues.extend(issues)

            # Tech detection via body + headers
            body = resp.text[:50_000]  # limita leitura
            full_content = body + str(dict(resp.headers))
            for tech, patterns in TECH_PATTERNS.items():
                if any(p.lower() in full_content.lower() for p in patterns):
                    result.technologies.append(tech)

            break  # sucesso no https, não precisa tentar http

        except (httpx.RequestError, httpx.HTTPStatusError, Exception):
            continue

    return result

"""
osint/utils/http_client.py — Cliente HTTP compartilhado com rate limiting e retry
"""

from __future__ import annotations

import asyncio
from typing import Any, Optional

import httpx

DEFAULT_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
    ),
    "Accept-Language": "pt-BR,pt;q=0.9,en;q=0.8",
}

_client: Optional[httpx.AsyncClient] = None


def get_client(timeout: int = 10) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        headers=DEFAULT_HEADERS,
        timeout=httpx.Timeout(timeout),
        follow_redirects=True,
        verify=False,          # alvos internos podem ter cert self-signed
        http2=True,
    )


async def safe_get(
    url: str,
    timeout: int = 10,
    retries: int = 2,
    delay: float = 0.5,
    **kwargs: Any,
) -> Optional[httpx.Response]:
    """
    GET com retry e backoff exponencial.
    Retorna None em caso de falha permanente.
    """
    for attempt in range(retries + 1):
        try:
            async with get_client(timeout) as client:
                resp = await client.get(url, **kwargs)
                return resp
        except (httpx.RequestError, httpx.TimeoutException):
            if attempt < retries:
                await asyncio.sleep(delay * (2 ** attempt))
    return None


async def safe_get_json(
    url: str,
    timeout: int = 10,
    **kwargs: Any,
) -> Optional[dict]:
    """GET que retorna JSON parseado ou None."""
    resp = await safe_get(url, timeout=timeout, **kwargs)
    if resp and resp.status_code == 200:
        try:
            return resp.json()
        except Exception:
            return None
    return None

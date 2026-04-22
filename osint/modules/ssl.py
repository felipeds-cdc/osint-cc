"""
osint/modules/ssl.py — Análise completa de certificado SSL/TLS
"""

from __future__ import annotations

import asyncio
import socket
import ssl
from datetime import datetime

from osint.config import Config
from osint.models import OSINTReport, SSLResult, Target


def _get_cert_info(hostname: str, port: int = 443, timeout: int = 10) -> dict:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode    = ssl.CERT_NONE  # coleta mesmo certs inválidos

    conn = ctx.wrap_socket(
        socket.create_connection((hostname, port), timeout=timeout),
        server_hostname=hostname,
    )
    cert       = conn.getpeercert()
    der_cert   = conn.getpeercert(binary_form=True)
    cipher     = conn.cipher()
    tls_version = conn.version()
    conn.close()
    return {"cert": cert, "cipher": cipher, "tls_version": tls_version}


async def run(target: Target, config: Config, report: OSINTReport) -> SSLResult:
    result = SSLResult()

    try:
        data = await asyncio.wait_for(
            asyncio.get_event_loop().run_in_executor(
                None, _get_cert_info, target.value, 443, config.timeout
            ),
            timeout=config.timeout + 2,
        )
    except Exception:
        return result

    cert = data.get("cert", {})
    if not cert:
        return result

    # Subject
    subject = dict(x[0] for x in cert.get("subject", []))
    result.subject = subject.get("commonName")

    # Issuer
    issuer = dict(x[0] for x in cert.get("issuer", []))
    result.issuer  = issuer.get("organizationName") or issuer.get("commonName")

    # Self-signed
    result.self_signed = (
        subject.get("commonName") == issuer.get("commonName")
        or subject.get("organizationName") == issuer.get("organizationName")
    )

    # Validity
    fmt = "%b %d %H:%M:%S %Y %Z"
    try:
        not_before       = datetime.strptime(cert["notBefore"], fmt)
        not_after        = datetime.strptime(cert["notAfter"],  fmt)
        result.valid_from  = not_before.isoformat()
        result.valid_until = not_after.isoformat()
        result.expired     = datetime.utcnow() > not_after
        result.days_left   = (not_after - datetime.utcnow()).days
    except Exception:
        pass

    # SAN names
    san = cert.get("subjectAltName", [])
    result.san_names = [v for _, v in san if v]

    # Cipher / TLS version
    cipher = data.get("cipher")
    if cipher:
        result.cipher  = cipher[0]
        result.version = data.get("tls_version")

    return result

"""
osint/models.py — Schemas Pydantic para todos os resultados de módulos
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


# ─────────────────────────────────────────────
# TARGET
# ─────────────────────────────────────────────

class TargetType(str, Enum):
    DOMAIN   = "domain"
    IP       = "ip"
    PHONE    = "phone"
    USERNAME = "username"


class Target(BaseModel):
    value: str
    type:  TargetType


# ─────────────────────────────────────────────
# MODULE RESULTS
# ─────────────────────────────────────────────

class DomainResult(BaseModel):
    domain:      str
    ip:          Optional[str]           = None
    reverse_dns: Optional[str]           = None
    whois:       dict[str, Any]          = Field(default_factory=dict)

class DNSResult(BaseModel):
    records: dict[str, list[str]]        = Field(default_factory=dict)

class SubdomainResult(BaseModel):
    found:    list[dict[str, str]]       = Field(default_factory=list)  # [{host, ip}]
    total:    int                        = 0

class HTTPResult(BaseModel):
    url:             Optional[str]       = None
    status_code:     Optional[int]       = None
    tech_headers:    dict[str, str]      = Field(default_factory=dict)
    security_headers: dict[str, str]     = Field(default_factory=dict)
    cookies:         list[str]           = Field(default_factory=list)
    cookie_issues:   list[str]           = Field(default_factory=list)
    redirect_chain:  list[str]           = Field(default_factory=list)
    server:          Optional[str]       = None
    technologies:    list[str]           = Field(default_factory=list)

class EmailResult(BaseModel):
    patterns:        list[str]           = Field(default_factory=list)
    whois_emails:    list[str]           = Field(default_factory=list)
    found_in_files:  list[str]           = Field(default_factory=list)

class GeoIPResult(BaseModel):
    ip:          Optional[str]           = None
    hostname:    Optional[str]           = None
    city:        Optional[str]           = None
    region:      Optional[str]           = None
    country:     Optional[str]           = None
    country_code: Optional[str]          = None
    org:         Optional[str]           = None
    asn:         Optional[str]           = None
    timezone:    Optional[str]           = None
    loc:         Optional[str]           = None
    maps_url:    Optional[str]           = None
    infrastructure: Optional[str]       = None

class ExposedFile(BaseModel):
    url:         str
    status_code: int
    size:        Optional[str]           = None
    emails:      list[str]              = Field(default_factory=list)

class FilesResult(BaseModel):
    exposed: list[ExposedFile]           = Field(default_factory=list)

class SocialResult(BaseModel):
    profiles:    dict[str, str]          = Field(default_factory=dict)  # {platform: url}
    dorks:       list[str]              = Field(default_factory=list)

class SecurityResult(BaseModel):
    spf:         Optional[str]           = None
    dmarc:       Optional[str]           = None
    dkim:        Optional[str]           = None
    https:       bool                    = False
    issues:      list[str]              = Field(default_factory=list)
    score:       int                     = 0   # 0=baixo, 1=médio, 2=alto risco

class SSLResult(BaseModel):
    subject:     Optional[str]           = None
    issuer:      Optional[str]           = None
    valid_from:  Optional[str]           = None
    valid_until: Optional[str]           = None
    san_names:   list[str]              = Field(default_factory=list)
    expired:     bool                    = False
    self_signed: bool                    = False
    days_left:   Optional[int]           = None
    cipher:      Optional[str]           = None
    version:     Optional[str]           = None

class PhoneResult(BaseModel):
    raw_number:          str
    formatted_intl:      Optional[str]   = None
    formatted_e164:      Optional[str]   = None
    formatted_mobile:    Optional[str]   = None
    country_code:        Optional[int]   = None
    national_number:     Optional[str]   = None
    region_code:         Optional[str]   = None
    location:            Optional[str]   = None
    carrier:             Optional[str]   = None
    timezone:            Optional[str]   = None
    is_valid:            bool            = False
    is_possible:         bool            = False
    number_type:         Optional[str]   = None

class UsernameResult(BaseModel):
    username:    str
    found:       dict[str, str]          = Field(default_factory=dict)   # {platform: url}
    not_found:   list[str]              = Field(default_factory=list)

class ShodanResult(BaseModel):
    ip:          Optional[str]           = None
    hostnames:   list[str]              = Field(default_factory=list)
    ports:       list[int]              = Field(default_factory=list)
    org:         Optional[str]           = None
    os:          Optional[str]           = None
    vulns:       list[str]              = Field(default_factory=list)
    banners:     list[dict[str, Any]]   = Field(default_factory=list)

class CRTShResult(BaseModel):
    subdomains:  list[str]              = Field(default_factory=list)
    total:       int                     = 0


# ─────────────────────────────────────────────
# REPORT AGREGADO
# ─────────────────────────────────────────────

class OSINTReport(BaseModel):
    target:      Target
    started_at:  datetime               = Field(default_factory=datetime.now)
    finished_at: Optional[datetime]     = None
    modules_run: list[str]              = Field(default_factory=list)

    # Resultados por módulo (todos opcionais)
    domain:      Optional[DomainResult]    = None
    dns:         Optional[DNSResult]       = None
    subdomains:  Optional[SubdomainResult] = None
    http:        Optional[HTTPResult]      = None
    emails:      Optional[EmailResult]     = None
    geoip:       Optional[GeoIPResult]     = None
    files:       Optional[FilesResult]     = None
    social:      Optional[SocialResult]    = None
    security:    Optional[SecurityResult]  = None
    ssl:         Optional[SSLResult]       = None
    phone:       Optional[PhoneResult]     = None
    username:    Optional[UsernameResult]  = None
    shodan:      Optional[ShodanResult]    = None
    crtsh:       Optional[CRTShResult]     = None

    def duration_seconds(self) -> Optional[float]:
        if self.finished_at:
            return (self.finished_at - self.started_at).total_seconds()
        return None

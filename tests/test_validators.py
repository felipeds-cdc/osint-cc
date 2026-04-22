"""
tests/test_validators.py — Testes unitários para parsing de alvos
"""

import pytest
from osint.models import TargetType
from osint.utils.validators import parse_target, sanitize_domain, is_private_ip


class TestParseTarget:
    def test_domain(self):
        t = parse_target("exemplo.com")
        assert t.type == TargetType.DOMAIN
        assert t.value == "exemplo.com"

    def test_domain_strips_https(self):
        t = parse_target("https://exemplo.com.br/")
        assert t.type == TargetType.DOMAIN
        assert t.value == "exemplo.com.br"

    def test_ipv4(self):
        t = parse_target("8.8.8.8")
        assert t.type == TargetType.IP

    def test_ipv6(self):
        t = parse_target("2001:4860:4860::8888")
        assert t.type == TargetType.IP

    def test_phone_e164(self):
        t = parse_target("+5511999999999")
        assert t.type == TargetType.PHONE
        assert t.value == "+5511999999999"

    def test_subdomain(self):
        t = parse_target("api.exemplo.com")
        assert t.type == TargetType.DOMAIN

    def test_invalid_raises(self):
        with pytest.raises(ValueError):
            parse_target("não é um alvo válido com espaços e $%@")


class TestSanitizeDomain:
    def test_removes_www(self):
        assert sanitize_domain("www.exemplo.com") == "exemplo.com"

    def test_strips_trailing_slash(self):
        assert sanitize_domain("exemplo.com/") == "exemplo.com"

    def test_lowercase(self):
        assert sanitize_domain("EXEMPLO.COM") == "exemplo.com"


class TestPrivateIP:
    def test_private(self):
        assert is_private_ip("192.168.1.1") is True
        assert is_private_ip("10.0.0.1") is True
        assert is_private_ip("127.0.0.1") is True

    def test_public(self):
        assert is_private_ip("8.8.8.8") is False
        assert is_private_ip("1.1.1.1") is False

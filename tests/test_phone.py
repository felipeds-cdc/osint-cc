"""
tests/test_phone.py — Testes do módulo de telefone
"""

import pytest
from osint.config import Config
from osint.models import OSINTReport, Target, TargetType
from osint.modules.phone import run


@pytest.mark.asyncio
async def test_phone_valid_br():
    target = Target(value="+5511999999999", type=TargetType.PHONE)
    config = Config()
    report = OSINTReport(target=target)

    result = await run(target=target, config=config, report=report)

    assert result.is_possible is True
    assert result.country_code == 55
    assert result.region_code == "BR"
    assert result.number_type is not None


@pytest.mark.asyncio
async def test_phone_invalid():
    target = Target(value="+000000000000", type=TargetType.PHONE)
    config = Config()
    report = OSINTReport(target=target)

    result = await run(target=target, config=config, report=report)

    assert result.is_valid is False


@pytest.mark.asyncio
async def test_phone_us():
    target = Target(value="+14155552671", type=TargetType.PHONE)
    config = Config()
    report = OSINTReport(target=target)

    result = await run(target=target, config=config, report=report)

    assert result.country_code == 1
    assert result.region_code == "US"

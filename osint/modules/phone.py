"""
osint/modules/phone.py — Análise de número de telefone (absorvido e expandido do GhostTR)
"""

from __future__ import annotations

import phonenumbers
from phonenumbers import carrier, geocoder, timezone as ph_timezone

from osint.config import Config
from osint.models import OSINTReport, PhoneResult, Target

TYPE_MAP: dict[int, str] = {
    phonenumbers.PhoneNumberType.MOBILE:          "Mobile",
    phonenumbers.PhoneNumberType.FIXED_LINE:       "Fixed Line",
    phonenumbers.PhoneNumberType.FIXED_LINE_OR_MOBILE: "Fixed Line or Mobile",
    phonenumbers.PhoneNumberType.TOLL_FREE:        "Toll Free",
    phonenumbers.PhoneNumberType.PREMIUM_RATE:     "Premium Rate",
    phonenumbers.PhoneNumberType.VOIP:             "VoIP",
    phonenumbers.PhoneNumberType.PAGER:            "Pager",
    phonenumbers.PhoneNumberType.UAN:              "UAN",
    phonenumbers.PhoneNumberType.VOICEMAIL:        "Voicemail",
    phonenumbers.PhoneNumberType.UNKNOWN:          "Unknown",
}


async def run(target: Target, config: Config, report: OSINTReport) -> PhoneResult:
    result = PhoneResult(raw_number=target.value)

    try:
        parsed = phonenumbers.parse(target.value, None)
    except phonenumbers.NumberParseException:
        return result

    result.is_valid    = phonenumbers.is_valid_number(parsed)
    result.is_possible = phonenumbers.is_possible_number(parsed)

    if not result.is_possible:
        return result

    result.country_code    = parsed.country_code
    result.national_number = str(parsed.national_number)
    result.region_code     = phonenumbers.region_code_for_number(parsed)

    result.formatted_intl   = phonenumbers.format_number(
        parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL
    )
    result.formatted_e164   = phonenumbers.format_number(
        parsed, phonenumbers.PhoneNumberFormat.E164
    )
    result.formatted_mobile = phonenumbers.format_number_for_mobile_dialing(
        parsed, result.region_code, with_formatting=True
    )

    result.location = geocoder.description_for_number(parsed, "pt")
    result.carrier  = carrier.name_for_number(parsed, "en")

    timezones       = ph_timezone.time_zones_for_number(parsed)
    result.timezone = ", ".join(timezones)

    num_type        = phonenumbers.number_type(parsed)
    result.number_type = TYPE_MAP.get(num_type, "Unknown")

    return result

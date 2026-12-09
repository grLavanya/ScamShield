"""Unit tests for text normalization and Indian scam rule matching."""

import pytest

from app.services.normalizer import normalize_message
from app.services.scam_rules import assess_scam_rules


# Parametrized cases covering all 7 deterministic Indian scam categories
@pytest.mark.parametrize(
    ("raw_text", "expected_category"),
    [
        (
            "Your SBI account will be blocked today. Update your KYC immediately.",
            "kyc_fraud",
        ),
        (
            "Approve the UPI collect request and enter UPI PIN to receive Rs 2500.",
            "upi_collect",
        ),
        (
            "CBI cyber crime notice: your Aadhaar is misused in money laundering.",
            "digital_arrest",
        ),
        (
            "Please share your OTP and CVV to complete card verification.",
            "otp_harvest",
        ),
        (
            "Part-time job! Earn Rs 3000 daily by liking YouTube videos on Telegram.",
            "job_scam",
        ),
        (
            "India Post parcel failed: pay Rs 25 redelivery fee for address update.",
            "courier_scam",
        ),
        (
            "Final warning: act within 2 hours to avoid legal action and penalty.",
            "urgency_pressure",
        ),
    ],
)
def test_scam_rule_categories_detected(
    raw_text: str,
    expected_category: str,
) -> None:
    """Verify each Indian fraud category triggers its expected rule."""
    # Normalize text and run deterministic scam rules
    normalized = normalize_message(raw_text)
    assessment = assess_scam_rules(normalized.cleaned, has_risky_url=False)
    # Confirm expected fraud category matched without dampening
    categories = {sig.category for sig in assessment.signals}
    assert expected_category in categories
    assert assessment.negation_guarded is False


# Parametrized advisories verifying negation-guard false-positive protection
@pytest.mark.parametrize(
    "advisory_text",
    [
        "RBI Kehta Hai: Your bank never asks for OTP or UPI PIN via SMS.",
        "Public advisory: Do not share your OTP or click unknown KYC links.",
        "Beware of fraud: CBI never conducts digital arrest over video call.",
    ],
)
def test_negation_guard_dampens_legitimate_advisories(
    advisory_text: str,
) -> None:
    """Ensure bank and police safety warnings are dampened by negation guards."""
    # Normalize advisory text and verify negation guard activates
    normalized = normalize_message(advisory_text)
    assessment = assess_scam_rules(normalized.cleaned, has_risky_url=False)
    assert assessment.negation_guarded is True
    assert len(assessment.guard_matches) >= 1
    # Confirm every matched signal weight is heavily dampened
    for sig in assessment.signals:
        assert sig.weight <= 7


def test_homoglyph_and_zero_width_normalization() -> None:
    """Ensure Cyrillic homoglyphs and zero-width chars fold to clean ASCII."""
    # Mix Cyrillic 'а', 'е', 'о' and zero-width spaces into a KYC lure
    obfuscated = "Upd\u200b\u0430te your KYC \u043er \u0430ccount will be bl\u043ecked"
    # Confirm folded text still matches KYC fraud rule
    normalized = normalize_message(obfuscated)
    assessment = assess_scam_rules(normalized.cleaned, has_risky_url=False)
    categories = {sig.category for sig in assessment.signals}
    assert "kyc_fraud" in categories


def test_phone_and_email_extraction() -> None:
    """Verify Indian mobile numbers and emails are extracted cleanly."""
    # Build sample containing +91 and bare 10-digit mobile numbers
    sample = (
        "Call +91 9876543210 or 9123456789 or write to helpdesk@example.com "
        "for urgent verification."
    )
    # Verify order-preserving extraction of phones and emails
    normalized = normalize_message(sample)
    # Confirm normalized text contains both Indian mobile numbers and email
    assert normalized.phones == ["9876543210", "9123456789"]
    assert normalized.emails == ["helpdesk@example.com"]

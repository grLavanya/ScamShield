"""Unit tests for weighted scoring, verdict bands, and safety advice."""

import pytest

from app.models.schemas import AnalyzeRequest
from app.services.scorer import assign_verdict, compute_fingerprint, score_message


# Parametrized boundary tests for Safe, Caution, and High Risk bands
@pytest.mark.parametrize(
    ("score", "expected_verdict"),
    [
        (0, "Safe"),
        (24, "Safe"),
        (25, "Caution"),
        (59, "Caution"),
        (60, "High Risk"),
        (100, "High Risk"),
    ],
)
def test_verdict_band_boundaries(score: int, expected_verdict: str) -> None:
    """Verify exact boundary thresholds for Safe, Caution, and High Risk."""
    # Check exact threshold mapping across all three verdict bands
    assert assign_verdict(score) == expected_verdict


def test_high_risk_kyc_scam_with_lookalike_url() -> None:
    """Verify combined KYC rule and lookalike URL produces High Risk."""
    # Combine KYC rule, spoofed SBI domain, and free webmail sender
    req = AnalyzeRequest(
        message=(
            "Urgent: your SBI account will be blocked within 24 hours. "
            "Update KYC at http://sbi-kyc-update.xyz/verify"
        ),
        channel="sms",
        sender_hint="alerts@gmail.com",
    )
    # Expect High Risk verdict, helpline advice, and sender mismatch
    res = score_message(req)
    assert res.verdict == "High Risk"
    assert res.risk_score >= 60
    assert any("1930" in tip for tip in res.advice)
    assert any(sig.category == "sender_mismatch" for sig in res.signals)


def test_safe_everyday_message_scores_zero() -> None:
    """Verify benign personal messages receive Safe verdict and zero score."""
    # Construct benign personal WhatsApp message
    req = AnalyzeRequest(
        message="Hi Priya, let us meet near Indiranagar metro at 6 PM.",
        channel="whatsapp",
    )
    # Expect Safe verdict with zero risk points
    res = score_message(req)
    assert res.verdict == "Safe"
    assert res.risk_score == 0
    assert res.signals == []


def test_legitimate_rbi_advisory_stays_safe() -> None:
    """Verify negation-guarded RBI advisory does not trigger High Risk."""
    # Construct genuine RBI awareness advisory
    req = AnalyzeRequest(
        message=(
            "RBI Kehta Hai: Your bank never asks for OTP, UPI PIN, or KYC "
            "via SMS links. Do not share OTP with anyone."
        ),
        channel="sms",
    )
    # Expect Safe verdict and dampening note
    res = score_message(req)
    assert res.verdict == "Safe"
    assert res.risk_score < 25
    assert "dampened" in res.confidence_note.lower()


def test_fingerprint_is_deterministic_16_char_hex() -> None:
    """Verify message fingerprint is stable and 16 hex characters long."""
    # Verify deterministic 16-char SHA-256 prefix
    first = compute_fingerprint("hello scamshield")
    second = compute_fingerprint("hello scamshield")
    assert first == second
    assert len(first) == 16

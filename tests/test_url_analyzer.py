"""Unit tests for URL extraction, shorteners, IP hosts, and brand lookalikes."""

import pytest

from app.services.normalizer import extract_urls
from app.services.url_analyzer import analyze_urls, inspect_single_url


# Parametrized URL heuristic checks for shorteners, IPs, TLDs, and punycode
@pytest.mark.parametrize(
    ("url", "expected_flag"),
    [
        ("https://bit.ly/kyc-verify-now", "shortened_url"),
        ("https://tinyurl.com/claim-cashback", "shortened_url"),
        ("http://192.168.10.55/sbi/portal", "ip_address_host"),
        ("https://indiapost-parcel.top/track", "suspicious_tld"),
        ("http://example-portal.com/verify", "insecure_http"),
        ("https://xn--sbi-kyc-0wa.com/verify", "punycode_homograph"),
    ],
)
def test_url_risk_flags_triggered(url: str, expected_flag: str) -> None:
    """Verify each risky URL heuristic sets its corresponding flag."""
    # Inspect URL and verify expected risk flag and positive score
    finding = inspect_single_url(url)
    assert expected_flag in finding.flags
    assert finding.risk_points > 0


# Parametrized brand spoofing and typosquatting checks for Indian institutions
@pytest.mark.parametrize(
    ("spoofed_url", "expected_brand"),
    [
        ("https://sbi-kyc-update.xyz/verify", "SBI"),
        ("https://hdfcbnak.com/verify", "HDFC Bank"),
        ("https://paytm-cashback-bonus.online/claim", "Paytm"),
        ("https://indiapost-delivery.club/pay", "India Post"),
        ("https://sb1-online.info/kyc", "SBI"),
    ],
)
def test_indian_brand_lookalike_detection(
    spoofed_url: str,
    expected_brand: str,
) -> None:
    """Verify spoofed and typosquatted Indian brand domains are flagged."""
    # Inspect spoofed URL and verify lookalike target brand
    finding = inspect_single_url(spoofed_url)
    assert "brand_lookalike" in finding.flags
    assert finding.lookalike_target == expected_brand
    assert finding.risk_points >= 35


# Parametrized allowlist checks for genuine Indian bank and gov domains
@pytest.mark.parametrize(
    "official_url",
    [
        "https://onlinesbi.sbi",
        "https://www.hdfcbank.com/personal",
        "https://www.indiapost.gov.in",
        "https://www.rbi.org.in",
    ],
)
def test_official_domains_not_flagged_as_lookalikes(official_url: str) -> None:
    """Ensure genuine Indian bank and government domains remain clean."""
    # Confirm genuine official domains receive zero risk points
    finding = inspect_single_url(official_url)
    assert "brand_lookalike" not in finding.flags
    assert finding.lookalike_target is None
    assert finding.risk_points == 0


def test_extract_urls_ignores_email_domains() -> None:
    """Ensure email addresses are not misclassified as standalone URLs."""
    # Include both an email address and an official URL in the same text
    text = "Reply to alerts@hdfcbank.com or visit https://www.hdfcbank.com."
    # Confirm only the actual URL is extracted and scored
    urls = extract_urls(text)
    assert urls == ["https://www.hdfcbank.com"]
    # Verify extracted official URL carries zero risk
    findings = analyze_urls(urls)
    assert len(findings) == 1
    assert findings[0].risk_points == 0

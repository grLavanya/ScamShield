"""URL risk inspection, shortener detection, and Indian brand lookalike checks."""

import ipaddress
import re
from urllib.parse import urlparse

from app.models.schemas import UrlFinding

# Known URL shortener hosts commonly abused to mask phishing destinations
SHORTENER_HOSTS: frozenset[str] = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "cutt.ly",
        "rb.gy",
        "is.gd",
        "shorturl.at",
        "ow.ly",
        "rebrand.ly",
        "tiny.cc",
    }
)

# High-risk or low-cost TLDs frequently seen in Indian SMS phishing
SUSPICIOUS_TLDS: frozenset[str] = frozenset(
    {
        "xyz",
        "top",
        "club",
        "click",
        "tk",
        "ml",
        "ga",
        "cf",
        "vip",
        "live",
        "online",
        "site",
        "link",
    }
)

# Official Indian banking, UPI, and government domains mapped by brand label
OFFICIAL_BRAND_DOMAINS: dict[str, tuple[str, ...]] = {
    "SBI": ("sbi.co.in", "onlinesbi.sbi", "bank.sbi"),
    "HDFC Bank": ("hdfcbank.com",),
    "ICICI Bank": ("icicibank.com",),
    "Axis Bank": ("axisbank.com",),
    "Kotak Bank": ("kotak.com",),
    "PNB": ("pnbindia.in",),
    "Paytm": ("paytm.com",),
    "PhonePe": ("phonepe.com",),
    "NPCI / BHIM": ("npci.org.in", "bhimupi.org.in"),
    "India Post": ("indiapost.gov.in",),
    "RBI": ("rbi.org.in",),
    "UIDAI / Aadhaar": ("uidai.gov.in",),
    "Income Tax": ("incometax.gov.in",),
}

# Brand stems used to catch hyphenated or typosquatted lookalike hosts
BRAND_STEMS: dict[str, tuple[str, ...]] = {
    "SBI": ("sbi", "onlinesbi", "yosbi"),
    "HDFC Bank": ("hdfc", "hdfcbank"),
    "ICICI Bank": ("icici", "icicibank"),
    "Axis Bank": ("axisbank", "axis-bank"),
    "Kotak Bank": ("kotak", "kotakbank"),
    "PNB": ("pnbindia", "pnb-kyc"),
    "Paytm": ("paytm", "paytmm"),
    "PhonePe": ("phonepe", "phonepay"),
    "NPCI / BHIM": ("npci", "bhimupi"),
    "India Post": ("indiapost", "india-post"),
    "RBI": ("rbi-india", "rbionline"),
    "UIDAI / Aadhaar": ("uidai", "myaadhaar"),
    "Income Tax": ("incometax", "efiling-tax"),
}

# Pattern to detect leet digit substitutions inside hostnames
LEET_TABLE = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s"})
PORT_STRIP_RE = re.compile(r":\d+$")


def _normalize_url(raw_url: str) -> str:
    """Ensure URL has a scheme so urlparse extracts the host reliably."""
    # Prepend HTTPS when a bare domain was extracted without a scheme
    lowered = raw_url.strip().lower()
    if lowered.startswith(("http://", "https://")):
        return raw_url.strip()
    return f"https://{raw_url.strip()}"


def _is_official_host(host: str, official_domains: tuple[str, ...]) -> bool:
    """Return True if host matches or is a subdomain of an official domain."""
    # Match exact official host or any legitimate subdomain under it
    for domain in official_domains:
        if host == domain or host.endswith(f".{domain}"):
            return True
    return False


def _is_ip_host(host: str) -> bool:
    """Check whether the hostname is a raw IPv4 or IPv6 literal."""
    # Strip brackets around IPv6 addresses before parsing
    cleaned = host.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def _levenshtein_distance(first: str, second: str) -> int:
    """Compute edit distance between two short domain labels."""
    # Initialize dynamic-programming row for edit-distance calculation
    if first == second:
        return 0
    if not first:
        return len(second)
    if not second:
        return len(first)
    # Advance row-by-row over characters of the first label
    prev_row = list(range(len(second) + 1))
    for i, ch_a in enumerate(first, start=1):
        curr_row = [i]
        for j, ch_b in enumerate(second, start=1):
            cost = 0 if ch_a == ch_b else 1
            curr_row.append(
                min(
                    curr_row[j - 1] + 1,
                    prev_row[j] + 1,
                    prev_row[j - 1] + cost,
                )
            )
        prev_row = curr_row
    return prev_row[-1]


def _detect_brand_lookalike(host: str) -> str | None:
    """Detect whether a non-official host mimics an Indian bank or agency."""
    # Fold common leet digits before checking brand stems and edit distance
    folded_host = host.translate(LEET_TABLE)
    host_labels = [part for part in folded_host.split(".") if part]
    for brand_name, official_domains in OFFICIAL_BRAND_DOMAINS.items():
        if _is_official_host(host, official_domains):
            return None
        stems = BRAND_STEMS.get(brand_name, ())
        for stem in stems:
            # Catch explicit brand name embedded in a spoofed domain
            if stem in folded_host:
                return brand_name
            # Catch close typosquatting on individual domain labels
            for label in host_labels:
                if len(stem) >= 5 and _levenshtein_distance(label, stem) <= 2:
                    return brand_name
    return None


def inspect_single_url(raw_url: str) -> UrlFinding:
    """Analyze a single URL for shorteners, IP hosts, TLDs, and lookalikes."""
    # Normalize scheme and extract lowercase hostname without port suffix
    normalized = _normalize_url(raw_url)
    parsed = urlparse(normalized)
    host = PORT_STRIP_RE.sub("", (parsed.hostname or "").lower())
    flags: list[str] = []
    risk_points = 0
    lookalike_target: str | None = None

    # Flag raw IP-address links used to bypass domain reputation checks
    if host and _is_ip_host(host):
        flags.append("ip_address_host")
        risk_points += 35

    # Flag URL shorteners that hide the true landing page
    if host in SHORTENER_HOSTS:
        flags.append("shortened_url")
        risk_points += 24

    # Flag suspicious low-cost TLDs common in SMS phishing campaigns
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld in SUSPICIOUS_TLDS:
        flags.append("suspicious_tld")
        risk_points += 18

    # Flag unencrypted HTTP links when explicitly present in the message
    if raw_url.strip().lower().startswith("http://"):
        flags.append("insecure_http")
        risk_points += 10

    # Check for Indian bank, UPI, or government domain impersonation
    if host:
        lookalike_target = _detect_brand_lookalike(host)
        if lookalike_target is not None:
            flags.append("brand_lookalike")
            risk_points += 35

    # Flag punycode internationalized domains used for homograph attacks
    if "xn--" in host:
        flags.append("punycode_homograph")
        risk_points += 25

    # Cap per-URL risk points at 60 to keep overall scoring balanced
    bounded_points = min(risk_points, 60)
    return UrlFinding(
        url=raw_url,
        host=host or "unknown",
        risk_points=bounded_points,
        flags=flags,
        lookalike_target=lookalike_target,
    )


def analyze_urls(urls: list[str]) -> list[UrlFinding]:
    """Inspect all extracted URLs and return their risk findings."""
    # Inspect every extracted URL in order
    return [inspect_single_url(url) for url in urls]

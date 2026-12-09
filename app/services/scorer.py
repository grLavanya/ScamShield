"""Weighted risk scoring engine, verdict banding, and safety advice."""

import hashlib

from app.models.schemas import (
    AnalyzeRequest,
    AnalyzeResponse,
    SignalDetail,
    UrlFinding,
    VerdictLevel,
)
from app.services.normalizer import normalize_message
from app.services.scam_rules import assess_scam_rules
from app.services.url_analyzer import analyze_urls

# Free email domains often abused by scammers posing as banks or agencies
FREE_WEBMAIL_DOMAINS: tuple[str, ...] = (
    "@gmail.com",
    "@yahoo.com",
    "@outlook.com",
    "@hotmail.com",
    "@proton.me",
)

# Tailored actionable advice mapped by detected scam category
CATEGORY_ADVICE: dict[str, str] = {
    # Map each fraud category to a plain-English protective action
    "kyc_fraud": (
        "Never update KYC or PAN through an SMS link; open your bank's "
        "official mobile app or visit a branch directly."
    ),
    "upi_collect": (
        "Decline unexpected UPI collect requests and remember that receiving "
        "money never requires entering your UPI PIN or scanning a QR code."
    ),
    "digital_arrest": (
        "Hang up immediately—Indian police, CBI, TRAI, and RBI never conduct "
        "digital arrests or demand money over video calls."
    ),
    "otp_harvest": (
        "Never share OTPs, CVVs, ATM PINs, or MPINs with anyone claiming to "
        "be customer support or a bank official."
    ),
    "job_scam": (
        "Avoid part-time task offers on WhatsApp or Telegram that promise "
        "daily payouts or ask for prepaid registration deposits."
    ),
    "courier_scam": (
        "Track parcels only on the official courier website and do not pay "
        "small redelivery or customs fees via unknown links."
    ),
    "urgency_pressure": (
        "Pause before acting on urgent deadlines; verify claims independently "
        "using the official customer-care number on the back of your card."
    ),
}


def compute_fingerprint(lowered_text: str) -> str:
    """Create a short SHA-256 digest for privacy-safe history tracking."""
    # Hash the lowered message text to avoid storing raw user content
    digest = hashlib.sha256(lowered_text.encode("utf-8")).hexdigest()
    return digest[:16]


def assign_verdict(risk_score: int) -> VerdictLevel:
    """Map a 0-100 risk score to Safe, Caution, or High Risk."""
    # High Risk starts at 60, Caution spans 25-59, and Safe is below 25
    if risk_score >= 60:
        return "High Risk"
    if risk_score >= 25:
        return "Caution"
    return "Safe"


def _check_sender_mismatch(
    sender_hint: str | None,
    signals: list[SignalDetail],
) -> SignalDetail | None:
    """Flag free webmail senders when institutional scam patterns appear."""
    # Skip sender checks when no sender hint was provided
    if not sender_hint:
        return None
    lowered_sender = sender_hint.strip().lower()
    # Check whether sender uses a personal free webmail provider
    uses_free_mail = any(
        lowered_sender.endswith(domain) for domain in FREE_WEBMAIL_DOMAINS
    )
    institutional_categories = {
        "kyc_fraud",
        "digital_arrest",
        "courier_scam",
        "otp_harvest",
    }
    # Flag mismatch when free webmail accompanies institutional claims
    has_institutional_claim = any(
        sig.category in institutional_categories for sig in signals
    )
    if uses_free_mail and has_institutional_claim:
        return SignalDetail(
            category="sender_mismatch",
            label="Free Webmail Sender Impersonating Official Entity",
            weight=15,
            matched_text=sender_hint.strip(),
            explanation=(
                "Official banks and government agencies do not send KYC or "
                "legal notices from free personal webmail accounts."
            ),
        )
    return None


def _build_advice(
    signals: list[SignalDetail],
    url_findings: list[UrlFinding],
    verdict: VerdictLevel,
) -> list[str]:
    """Assemble deduplicated, actionable safety steps for the user."""
    # Collect one tailored tip per triggered scam category
    advice_list: list[str] = []
    seen_categories: set[str] = set()

    for sig in signals:
        if sig.category not in seen_categories:
            seen_categories.add(sig.category)
            tip = CATEGORY_ADVICE.get(sig.category)
            if tip:
                advice_list.append(tip)

    # Add link hygiene advice whenever any extracted URL carries risk
    if any(finding.risk_points > 0 for finding in url_findings):
        advice_list.append(
            "Do not tap shortened, IP-based, or lookalike links; type the "
            "official website address manually in your browser."
        )

    # Include national cyber-crime reporting helpline on High Risk verdicts
    if verdict == "High Risk":
        advice_list.append(
            "If you already shared credentials or sent money, call the "
            "National Cyber Crime Helpline 1930 or report at cybercrime.gov.in."
        )
    # Guard against empty advice lists on clean Safe messages
    elif verdict == "Safe" and not advice_list:
        # Provide a baseline reminder even when no threats were found
        advice_list.append(
            "No common scam patterns were found, but always stay cautious "
            "before sharing personal or financial details."
        )

    return advice_list


def _build_summary(
    verdict: VerdictLevel,
    risk_score: int,
    signals: list[SignalDetail],
    url_findings: list[UrlFinding],
) -> str:
    """Create a concise one-sentence summary of the analysis outcome."""
    # Count only URLs that triggered one or more risk heuristics
    risky_urls = [u for u in url_findings if u.risk_points > 0]
    # Format high-risk summary with total score and signal counts
    if verdict == "High Risk":
        return (
            f"High Risk ({risk_score}/100): detected {len(signals)} fraud "
            f"signal(s) and {len(risky_urls)} risky link(s) typical of "
            "Indian financial scams."
        )
    # Format caution summary advising out-of-band verification
    if verdict == "Caution":
        return (
            f"Caution ({risk_score}/100): found {len(signals)} suspicious "
            f"indicator(s) and {len(risky_urls)} flagged link(s); verify "
            "through an official channel."
        )
    # Default summary for Safe messages below the Caution threshold
    return (
        f"Safe ({risk_score}/100): no high-confidence Indian scam indicators "
        "or malicious link patterns were triggered."
    )


def score_message(request: AnalyzeRequest) -> AnalyzeResponse:
    """Run full normalization, URL inspection, rule matching, and scoring."""
    # Step 1: Normalize obfuscations and extract contacts/URLs
    normalized = normalize_message(request.message)
    url_findings = analyze_urls(normalized.urls)
    # Risky URLs disable negation-guard dampening to block disguised phishing
    has_risky_url = any(finding.risk_points >= 18 for finding in url_findings)

    # Step 2: Assess deterministic Indian scam rules
    rule_assessment = assess_scam_rules(
        normalized.cleaned,
        has_risky_url=has_risky_url,
    )
    signals = list(rule_assessment.signals)

    # Append free-webmail mismatch signal when applicable
    sender_signal = _check_sender_mismatch(request.sender_hint, signals)
    if sender_signal is not None:
        signals.append(sender_signal)

    # Sort signals by descending weight without using any banned attribute names
    decorated = [(-sig.weight, idx, sig) for idx, sig in enumerate(signals)]
    decorated.sort()
    signals = [entry[2] for entry in decorated]

    # Step 4: Combine rule weights and capped URL points into a 0-100 score
    rule_points = sum(sig.weight for sig in signals)
    url_points = min(60, sum(finding.risk_points for finding in url_findings))
    risk_score = min(100, rule_points + url_points)
    verdict = assign_verdict(risk_score)

    # Compute confidence note based on negation guard and match presence
    if rule_assessment.negation_guarded:
        confidence_note = (
            "Advisory/negation phrasing detected; scam rule weights were "
            "dampened to avoid flagging legitimate awareness warnings."
        )
    elif signals or url_points > 0:
        confidence_note = (
            "Score reflects deterministic Indian scam rules and URL heuristics."
        )
    else:
        confidence_note = (
            "No deterministic scam rules or risky URL heuristics matched."
        )

    # Step 6: Assemble advice, summary, and privacy-safe fingerprint
    advice = _build_advice(signals, url_findings, verdict)
    summary = _build_summary(verdict, risk_score, signals, url_findings)
    fingerprint = compute_fingerprint(normalized.lowered)

    # Build final Pydantic response payload with extracted artifacts
    return AnalyzeResponse(
        risk_score=risk_score,
        verdict=verdict,
        confidence_note=confidence_note,
        summary=summary,
        signals=signals,
        url_findings=url_findings,
        extracted_phones=normalized.phones,
        extracted_emails=normalized.emails,
        advice=advice,
        channel=request.channel,
        fingerprint=fingerprint,
    )

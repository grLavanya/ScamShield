"""Deterministic Indian scam rule definitions and negation guards."""

import re
from dataclasses import dataclass

from app.models.schemas import SignalDetail


@dataclass(frozen=True)
class ScamRule:
    """Single deterministic rule for an Indian fraud pattern."""

    # Keep raw category ID, display label, score weight, regex, and advice
    category: str
    label: str
    weight: int
    pattern: re.Pattern[str]
    explanation: str


@dataclass(frozen=True)
class RuleAssessment:
    """Aggregated rule matches and negation-guard metadata."""

    # Bundle matched signals with negation-guard status
    signals: list[SignalDetail]
    negation_guarded: bool
    guard_matches: list[str]


# Deterministic rule catalog covering major Indian SMS, WhatsApp, and email scams
SCAM_RULES: tuple[ScamRule, ...] = (
    # Rule 1: Fake KYC, PAN, Aadhaar, or utility disconnection lures
    ScamRule(
        category="kyc_fraud",
        label="Fake KYC or Account Suspension Threat",
        weight=30,
        pattern=re.compile(
            r"\b(?:update\s+(?:your\s+)?(?:kyc|pan|aadhaar)|re-?kyc|"
            r"(?:account|sim|card|service)\s+(?:will\s+be\s+|is\s+)?"
            r"(?:blocked|suspended|deactivated|closed|disconnected)|"
            r"electricity\s+(?:bill|power)\s+(?:overdue|disconnect))\b",
            re.IGNORECASE,
        ),
        # Explain why fake KYC alerts trick victims into phishing portals
        explanation=(
            "Scammers impersonate banks, telecoms, or power boards claiming "
            "urgent KYC or bill failure to force clicks on phishing links."
        ),
    ),
    # Rule 2: UPI collect requests and fake cashback/refund traps
    ScamRule(
        category="upi_collect",
        label="UPI Collect Request or Fake Cashback Trap",
        weight=30,
        pattern=re.compile(
            r"\b(?:approve\s+(?:the\s+)?(?:upi\s+collect|upi|collect)\s+request|"
            r"enter\s+(?:your\s+)?(?:upi\s+)?pin\s+to\s+(?:receive|claim)|"
            r"scan\s+(?:the\s+)?qr\s+(?:code\s+)?to\s+(?:receive|get)|"
            r"(?:won|claim|eligible\s+for)\s+(?:rs\.?|inr)?\s*\d[\d,]*\s*"
            r"(?:cashback|refund|reward|lottery|prize))\b",
            re.IGNORECASE,
        ),
        # Explain why UPI PIN or QR scans only authorize outgoing debits
        explanation=(
            "You never need to enter a UPI PIN or scan a QR code to receive "
            "money; doing so authorizes an outgoing debit."
        ),
    ),
    # Rule 3: Digital arrest and law-enforcement impersonation scams
    ScamRule(
        category="digital_arrest",
        label="Digital Arrest or Law Enforcement Impersonation",
        weight=35,
        pattern=re.compile(
            r"\b(?:digital\s+arrest|arrest\s+warrant|"
            r"(?:cbi|trai|enforcement\s+directorate|ncb|customs|cyber\s*crime)"
            r"\s+(?:officer|department|notice|case|investigation)|"
            r"parcel\s+(?:seized|confiscated|held)|"
            r"aadhaar\s+(?:misused|linked\s+to\s+laundering)|"
            r"join\s+(?:skype|whatsapp)\s+video\s+call\s+for\s+inquiry)\b",
            re.IGNORECASE,
        ),
        # Clarify that real agencies never hold video-call digital arrests
        explanation=(
            "Indian police and central agencies never conduct 'digital arrests' "
            "or demand money over video calls to settle cases."
        ),
    ),
    # Rule 4: Direct OTP, CVV, ATM PIN, or MPIN harvesting attempts
    ScamRule(
        category="otp_harvest",
        label="OTP, PIN, or Card Credential Request",
        weight=32,
        pattern=re.compile(
            r"\b(?:(?:share|send|tell|provide|confirm|verify)\s+(?:your\s+)?"
            r"(?:otp|mpin|upi\s*pin|atm\s*pin|cvv|card\s+number|expiry)|"
            r"one[\s\-]time\s+passcode\s+for\s+verification)\b",
            re.IGNORECASE,
        ),
        # Remind users that genuine support never requests OTP or PIN
        explanation=(
            "Banks and payment apps never ask you to share an OTP, CVV, or "
            "PIN via message, call, or external form."
        ),
    ),
    # Rule 5: Part-time YouTube/Google review and Telegram task lures
    ScamRule(
        category="job_scam",
        label="Part-Time Task or Prepaid Job Lure",
        weight=26,
        pattern=re.compile(
            r"\b(?:part[\s\-]time\s+job|work\s+from\s+home|"
            r"earn\s+(?:rs\.?|inr)?\s*\d[\d,]*\s*(?:daily|per\s+day|weekly)|"
            r"(?:like|subscribe)\s+(?:youtube|instagram)\s+(?:videos?|posts?)|"
            r"rate\s+(?:hotels?|restaurants?|google\s+maps)|"
            r"prepaid\s+task|join\s+our\s+telegram\s+(?:channel|hr))\b",
            re.IGNORECASE,
        ),
        # Warn against prepaid deposit traps in social-media task scams
        explanation=(
            "Fraudsters lure victims with easy daily earnings for liking videos "
            "or reviews, then demand prepaid deposits."
        ),
    ),
    # Rule 6: Fake courier delivery or customs clearance fee alerts
    ScamRule(
        category="courier_scam",
        label="Fake Courier Delivery or Customs Fee",
        weight=25,
        pattern=re.compile(
            r"\b(?:(?:india\s*post|bluedart|dtdc|delhivery|dhl)\s+"
            r"(?:parcel|package|delivery|courier)|"
            r"(?:incomplete|invalid)\s+address\s+(?:update|confirm)|"
            r"(?:pay|settle)\s+(?:rs\.?|inr)?\s*\d+\s*"
            r"(?:redelivery|warehouse|customs|clearance)\s+fee)\b",
            re.IGNORECASE,
        ),
        # Warn against small courier fee lures leading to card theft
        explanation=(
            "Fake delivery alerts ask for small redelivery or customs fees to "
            "steal card credentials on spoofed courier portals."
        ),
    ),
    # Rule 7: Artificial deadlines and legal-action fear tactics
    ScamRule(
        category="urgency_pressure",
        label="Artificial Urgency or Penalty Pressure",
        weight=16,
        pattern=re.compile(
            r"\b(?:within\s+(?:2|two|12|24)\s+hours|urgent\s+action|"
            r"final\s+(?:warning|notice)|last\s+chance|"
            r"legal\s+action\s+(?:will\s+be\s+)?initiated|"
            r"immediately\s+to\s+avoid\s+(?:penalty|suspension|block))\b",
            re.IGNORECASE,
        ),
        # Explain how panic deadlines prevent independent verification
        explanation=(
            "High-pressure deadlines are used to induce panic so victims act "
            "before verifying with an official channel."
        ),
    ),
)

# Guard patterns recognizing legitimate bank, RBI, or police safety advisories
NEGATION_GUARD_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:never\s+(?:asks?|call|send|click|share|pay)|"
        r"does\s+not\s+ask|do\s+not\s+(?:share|click|enter|pay)|"
        r"don'?t\s+(?:share|click|enter|pay))\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:beware\s+of\s+(?:fraud|scam|fake)|"
        r"public\s+(?:awareness|advisory)|"
        r"report\s+(?:at\s+)?(?:cybercrime\.gov\.in|1930)|"
        r"rbi\s+(?:kehta\s+hai|advises|never))\b",
        re.IGNORECASE,
    ),
)


def detect_negation_guards(text: str) -> list[str]:
    """Identify protective or advisory phrases that prevent false alarms."""
    # Collect any protective phrases found in the normalized message
    matches: list[str] = []
    for guard_re in NEGATION_GUARD_PATTERNS:
        found = guard_re.search(text)
        if found:
            matches.append(found.group(0))
    return matches


def assess_scam_rules(
    cleaned_text: str,
    has_risky_url: bool = False,
) -> RuleAssessment:
    """Run all deterministic scam rules with negation-guard dampening."""
    guard_matches = detect_negation_guards(cleaned_text)
    # Apply dampening only when advisory language appears without risky links
    negation_guarded = bool(guard_matches) and not has_risky_url
    # Bundle matched signals with negation-guard status
    signals: list[SignalDetail] = []

    # Run each compiled rule against the cleaned message text
    for rule in SCAM_RULES:
        match = rule.pattern.search(cleaned_text)
        if not match:
            continue
        # Reduce weight sharply when the text is clearly a safety warning
        effective_weight = max(4, rule.weight // 5) if negation_guarded else rule.weight
        explanation = rule.explanation
        # Append a transparent note whenever dampening was applied
        if negation_guarded:
            explanation = (
                f"{rule.explanation} (Dampened: protective advisory phrasing "
                "was detected in this message.)"
            )
        # Record matched snippet and effective weight for explanation
        signals.append(
            SignalDetail(
                category=rule.category,
                label=rule.label,
                weight=effective_weight,
                matched_text=match.group(0),
                explanation=explanation,
            )
        )

    return RuleAssessment(
        signals=signals,
        negation_guarded=negation_guarded,
        guard_matches=guard_matches,
    )

"""Pydantic v2 request and response schemas for ScamShield."""

from typing import Literal

from pydantic import BaseModel, Field, field_validator

# Allowed message delivery channels supported by the analyzer
ChannelType = Literal["sms", "whatsapp", "email", "other"]

# Risk verdict bands returned by the scoring engine
VerdictLevel = Literal["Safe", "Caution", "High Risk"]


class AnalyzeRequest(BaseModel):
    """Incoming payload for analyzing a suspicious message."""

    # Enforce strict length bounds on the raw message text
    message: str = Field(
        ...,
        min_length=5,
        max_length=5000,
        description="Raw SMS, WhatsApp, or email text to inspect",
    )
    # Channel helps contextualize advice and history stats
    channel: ChannelType = Field(
        default="sms",
        description="Channel where the message was received",
    )
    # Optional sender header or phone label with safe character rules
    sender_hint: str | None = Field(
        default=None,
        max_length=120,
        pattern=r"^[A-Za-z0-9@._+\-\s]*$",
        description="Optional sender ID, email, or phone number",
    )

    @field_validator("message")
    @classmethod
    def validate_non_blank_message(cls, value: str) -> str:
        """Ensure message contains meaningful non-whitespace text."""
        # Strip leading and trailing whitespace before length check
        cleaned = value.strip()
        if len(cleaned) < 5:
            raise ValueError("Message must contain at least 5 visible characters.")
        return cleaned


class SignalDetail(BaseModel):
    """Single explainable fraud indicator detected in the message."""

    # Broad scam family such as kyc_fraud or digital_arrest
    category: str
    # Human-readable title for the UI breakdown list
    label: str
    # Contribution of this signal toward the total risk score
    weight: int = Field(..., ge=0, le=100)
    # Exact matched snippet for transparent explanation
    matched_text: str
    # Plain-English reason why this pattern is risky
    explanation: str


class UrlFinding(BaseModel):
    """Risk assessment details for a single extracted URL."""

    # Original URL string extracted from the message
    url: str
    # Normalized hostname parsed from the URL
    host: str
    # Numeric risk contribution from URL heuristics
    risk_points: int = Field(..., ge=0, le=100)
    # List of triggered URL risk flags
    flags: list[str]
    # Official Indian brand name if lookalike spoofing is detected
    lookalike_target: str | None = None


class AnalyzeResponse(BaseModel):
    """Complete explainable analysis result returned to the client."""

    # Bounded 0-100 risk score
    risk_score: int = Field(..., ge=0, le=100)
    # Verdict band derived from the final risk score
    verdict: VerdictLevel
    # Short note explaining score certainty or negation dampening
    confidence_note: str
    # One-sentence plain-English summary of the findings
    summary: str
    # Ordered list of detected scam signals
    signals: list[SignalDetail]
    # Risk breakdown for any links found in the message
    url_findings: list[UrlFinding]
    # Indian phone numbers extracted during normalization
    extracted_phones: list[str]
    # Email addresses extracted during normalization
    extracted_emails: list[str]
    # Actionable next steps tailored to the detected scam types
    advice: list[str]
    # Echoed channel for display consistency
    channel: ChannelType
    # Short SHA-256 digest used for privacy-safe history tracking
    fingerprint: str


class SamplePreset(BaseModel):
    """Prebuilt scam or safe message preset for quick testing."""

    # Unique preset identifier
    sample_id: str
    # Short label shown on the preset button
    title: str
    # Associated channel for the preset
    channel: ChannelType
    # Preset message body
    message: str
    # Optional sender hint for realistic context
    sender_hint: str | None = None


class HistoryEntry(BaseModel):
    """Privacy-safe redacted record of a past analysis."""

    # Truncated SHA-256 hash of the normalized message
    fingerprint: str
    # Channel of the analyzed message
    channel: ChannelType
    # Computed risk score
    risk_score: int
    # Verdict band assigned
    verdict: VerdictLevel
    # Redacted short preview with digits masked
    preview: str
    # UTC ISO timestamp when the check ran
    recorded_at: str


class HistorySummary(BaseModel):
    """Aggregate statistics and recent redacted history."""

    # Total checks recorded in memory
    total_checked: int
    # Count of High Risk verdicts
    high_risk_count: int
    # Count of Caution verdicts
    caution_count: int
    # Count of Safe verdicts
    safe_count: int
    # Most recent redacted check entries
    recent_entries: list[HistoryEntry]


class HealthResponse(BaseModel):
    """Service liveness payload for container health checks."""

    # Current service status string
    status: str
    # Application name
    service: str
    # Semantic version string
    version: str

"""FastAPI route handlers for ScamShield analysis, samples, and history."""

import logging

from fastapi import APIRouter, HTTPException, status

from app.models.schemas import (
    AnalyzeRequest,
    AnalyzeResponse,
    HealthResponse,
    HistorySummary,
    SamplePreset,
)
from app.services.history_store import history_store
from app.services.scorer import score_message

# Module-level logger for structured error diagnostics
logger = logging.getLogger("scamshield.api")

router = APIRouter(prefix="/api", tags=["scamshield"])

# Curated Indian scam and legitimate-advisory presets for one-click demos
SAMPLE_PRESETS: tuple[SamplePreset, ...] = (
    # Preset 1: Classic SBI KYC suspension lure with a spoofed TLD
    SamplePreset(
        sample_id="kyc-sbi",
        title="Fake SBI KYC Block",
        channel="sms",
        sender_hint="AD-SBIALR",
        message=(
            "Dear customer, your SBI account will be blocked within 24 hours. "
            "Update your KYC and PAN immediately at http://sbi-kyc-update.xyz/verify"
        ),
    ),
    # Preset 2: UPI collect trap disguised as a cashback reward
    SamplePreset(
        sample_id="upi-cashback",
        title="UPI Collect Cashback",
        channel="whatsapp",
        sender_hint="+919876543210",
        message=(
            "Congratulations! You won Rs 4,999 cashback on PhonePe. "
            "Approve the UPI collect request and enter your UPI PIN to receive "
            "the reward now: https://bit.ly/claim-upi-bonus"
        ),
    ),
    # Preset 3: Digital arrest impersonation citing CBI and TRAI
    SamplePreset(
        sample_id="digital-arrest",
        title="Digital Arrest Threat",
        channel="whatsapp",
        sender_hint="CBI Desk",
        message=(
            "TRAI and CBI cyber crime notice: your Aadhaar is misused in money "
            "laundering and a parcel seized at customs. Join Skype video call "
            "for inquiry or face digital arrest warrant immediately."
        ),
    ),
    # Preset 4: Spoofed India Post fee sent from a free webmail address
    SamplePreset(
        sample_id="courier-fee",
        title="Fake India Post Fee",
        channel="sms",
        sender_hint="support@gmail.com",
        message=(
            "India Post parcel delivery failed due to incomplete address update. "
            "Pay Rs 25 redelivery fee within 2 hours at "
            "https://indiapost-parcel.top/track"
        ),
    ),
    # Preset 5: Part-time YouTube and Telegram prepaid task lure
    SamplePreset(
        sample_id="job-telegram",
        title="Part-Time Task Lure",
        channel="whatsapp",
        message=(
            "Work from home part-time job! Earn Rs 3,500 daily by liking "
            "YouTube videos and rating hotels. Join our Telegram HR channel "
            "to start your first prepaid task."
        ),
    ),
    # Preset 6: Legitimate RBI awareness SMS protected by negation guards
    SamplePreset(
        sample_id="safe-advisory",
        title="Legitimate RBI Advisory",
        channel="sms",
        sender_hint="VM-RBISAY",
        message=(
            "RBI Kehta Hai: Your bank never asks for your OTP, UPI PIN, or "
            "KYC update over SMS links. Do not share OTP with anyone and "
            "report fraud at cybercrime.gov.in or 1930."
        ),
    ),
)


@router.post("/analyze", response_model=AnalyzeResponse)
def analyze_message(payload: AnalyzeRequest) -> AnalyzeResponse:
    """Analyze a suspicious message and return an explainable risk verdict."""
    # Score the incoming message and store a digit-masked history record
    try:
        result = score_message(payload)
        history_store.record_check(result, payload.message)
        return result
    except ValueError as exc:
        # Surface custom validator failures as HTTP 422
        logger.warning("Validation error while analyzing message: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc
    except Exception as exc:
        # Log unexpected failures without leaking stack traces to callers
        logger.exception("Unexpected error during message analysis")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Unable to analyze message due to an internal error.",
        ) from exc


@router.get("/samples", response_model=list[SamplePreset])
def list_samples() -> list[SamplePreset]:
    """Return curated Indian scam and safe advisory presets."""
    # Return a fresh list copy of the immutable preset tuple
    try:
        return list(SAMPLE_PRESETS)
    except Exception as exc:
        # Log preset loading errors cleanly
        logger.exception("Failed to load sample presets")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Unable to load sample presets.",
        ) from exc


@router.get("/history", response_model=HistorySummary)
def get_history() -> HistorySummary:
    """Return privacy-safe redacted check history and aggregate counts."""
    # Read thread-safe snapshot from the in-memory store
    try:
        return history_store.get_summary()
    except Exception as exc:
        # Report internal store errors as HTTP 500
        logger.exception("Failed to retrieve history summary")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Unable to retrieve scan history.",
        ) from exc


@router.get("/health", response_model=HealthResponse)
def health_check() -> HealthResponse:
    """Return service liveness metadata for Render and CI probes."""
    # Lightweight readiness payload with no external dependencies
    return HealthResponse(
        status="ok",
        service="ScamShield",
        version="1.0.0",
    )

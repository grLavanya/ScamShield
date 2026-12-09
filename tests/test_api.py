"""Integration tests for FastAPI endpoints, headers, and input validation."""

from fastapi.testclient import TestClient

from app.main import app
from app.services.history_store import history_store

# Shared synchronous test client for the FastAPI app
client = TestClient(app)


def test_health_endpoint_and_security_headers() -> None:
    """Verify /api/health returns 200 and strict browser security headers."""
    # Verify health payload and defensive browser headers
    response = client.get("/api/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["service"] == "ScamShield"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"


def test_frontend_index_served_at_root() -> None:
    """Verify GET / serves the static HTML5 interface."""
    # Confirm single-origin HTML entry page loads
    response = client.get("/")
    assert response.status_code == 200
    assert "ScamShield" in response.text


def test_samples_endpoint_returns_presets() -> None:
    """Verify /api/samples returns curated Indian scam presets."""
    # Confirm curated Indian scam presets are exposed
    response = client.get("/api/samples")
    assert response.status_code == 200
    samples = response.json()
    assert len(samples) >= 5
    assert any(item["sample_id"] == "digital-arrest" for item in samples)


def test_analyze_and_history_redaction_flow() -> None:
    """Verify /api/analyze records digit-redacted history in /api/history."""
    # Reset in-memory history before running end-to-end check
    history_store.clear()
    payload = {
        "message": (
            "Approve UPI collect request within 2 hours for Rs 5000 cashback "
            "from +919876543210 at https://bit.ly/upi-reward"
        ),
        "channel": "whatsapp",
    }
    analyze_res = client.post("/api/analyze", json=payload)
    # Assert JSON response includes Risk score and High Risk verdict
    assert analyze_res.status_code == 200
    data = analyze_res.json()
    assert data["verdict"] == "High Risk"
    assert data["risk_score"] >= 60

    history_res = client.get("/api/history")
    assert history_res.status_code == 200
    history = history_res.json()
    assert history["total_checked"] == 1
    assert history["high_risk_count"] == 1
    # Confirm raw phone digits are masked in stored history preview
    assert "9876543210" not in history["recent_entries"][0]["preview"]


def test_analyze_rejects_short_or_blank_message() -> None:
    """Verify Pydantic validation rejects messages under 5 visible chars."""
    # Confirm short and whitespace-only inputs fail Pydantic validation
    short_res = client.post("/api/analyze", json={"message": "hi"})
    assert short_res.status_code == 422

    blank_res = client.post("/api/analyze", json={"message": "       "})
    assert blank_res.status_code == 422

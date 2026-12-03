"""Unit tests for Twilio X-Twilio-Signature HMAC-SHA1 validation & proxy URL resolution."""

from __future__ import annotations

import pytest

from app.twilio_security import (
    compute_twilio_signature,
    resolve_public_url,
    resolve_ws_url,
    validate_twilio_signature,
)


def test_official_twilio_hmac_sha1_vector() -> None:
    """Verify exact match against Twilio's official documented HMAC-SHA1 vector."""
    auth_token = "12345"
    url = "https://mycompany.com/myapp.php?foo=1&bar=2"
    params = {
        "CallSid": "CA1234567890ABCDE",
        "Caller": "+12349013030",
        "Digits": "1234",
        "From": "+12349013030",
        "To": "+18005551212",
    }
    sig = compute_twilio_signature(auth_token, url, params)
    # Exact Twilio docs vector: Base64(HMAC-SHA1("12345", url + sorted key+value))
    assert sig == "0/KCTR6DLpKmkAf8muzZqo1nDgQ="
    assert validate_twilio_signature(auth_token, url, sig, params) is True


def test_param_order_invariance() -> None:
    token = "test_secret_token"
    url = "https://relay.example.com/twiml/voice"
    sig_a = compute_twilio_signature(token, url, [("To", "+1555"), ("From", "+1444"), ("CallSid", "CA1")])
    sig_b = compute_twilio_signature(token, url, {"From": "+1444", "CallSid": "CA1", "To": "+1555"})
    assert sig_a == sig_b


def test_case_sensitive_unix_key_sorting() -> None:
    token = "secret"
    url = "https://relay.example.com/twiml/voice"
    # Uppercase 'B' comes before lowercase 'a' in ASCII/Unix sort
    sig_mixed = compute_twilio_signature(token, url, {"a": "1", "B": "2"})
    sig_manual = compute_twilio_signature(token, f"{url}B2a1", None)
    assert sig_mixed == sig_manual


def test_websocket_wss_signature_validation() -> None:
    token = "ws_auth_token"
    ws_url = "wss://crisis.example.com/ws/conversation-relay"
    sig = compute_twilio_signature(token, ws_url, None)
    assert validate_twilio_signature(token, ws_url, sig, None) is True


def test_trailing_slash_mismatch_fails_validation() -> None:
    token = "ws_auth_token"
    sig = compute_twilio_signature(token, "wss://crisis.example.com/ws/conversation-relay", None)
    assert (
        validate_twilio_signature(
            token, "wss://crisis.example.com/ws/conversation-relay/", sig, None
        )
        is False
    )


def test_tampered_param_fails_validation() -> None:
    token = "secret_123"
    url = "https://relay.example.com/twiml/voice"
    sig = compute_twilio_signature(token, url, {"From": "+49301234", "CallSid": "CA99"})
    assert (
        validate_twilio_signature(
            token, url, sig, {"From": "+49309999", "CallSid": "CA99"}
        )
        is False
    )


def test_wrong_token_and_missing_signature_rejected() -> None:
    url = "https://relay.example.com/twiml/voice"
    sig = compute_twilio_signature("real_token", url, {"CallSid": "CA1"})
    assert validate_twilio_signature("wrong_token", url, sig, {"CallSid": "CA1"}) is False
    assert validate_twilio_signature("real_token", url, None, {"CallSid": "CA1"}) is False
    assert validate_twilio_signature("real_token", url, "", {"CallSid": "CA1"}) is False


def test_empty_auth_token_raises() -> None:
    with pytest.raises(ValueError):
        compute_twilio_signature("", "https://example.com/twiml", {})


def test_resolve_public_url_respects_forwarded_headers_and_override() -> None:
    url = resolve_public_url(
        "http://127.0.0.1:8080/twiml/voice?mode=conversation-relay",
        {"x-forwarded-proto": "https", "x-forwarded-host": "demo.trycloudflare.com"},
    )
    assert url == "https://demo.trycloudflare.com/twiml/voice?mode=conversation-relay"

    overridden = resolve_public_url(
        "http://127.0.0.1:8080/twiml/voice",
        {"host": "127.0.0.1:8080"},
        public_base_url="https://incident.acme.eu/",
    )
    assert overridden == "https://incident.acme.eu/twiml/voice"


def test_resolve_ws_url_converts_scheme_cleanly() -> None:
    assert (
        resolve_ws_url(
            "http://127.0.0.1:8080/ws/conversation-relay",
            {"x-forwarded-proto": "https", "x-forwarded-host": "voice.acme.eu"},
        )
        == "wss://voice.acme.eu/ws/conversation-relay"
    )
    assert (
        resolve_ws_url("http://localhost:8080/ws/conversation-relay", {"host": "localhost:8080"})
        == "ws://localhost:8080/ws/conversation-relay"
    )

"""Unit tests for configuration resolution, LLM provider routing/fallback, and session metrics."""

from __future__ import annotations

import asyncio

import pytest

from app.config import Settings
from app.llm_providers import (
    _chunk_for_voice_streaming,
    compose_deterministic_response,
    execute_turn_tools,
    stream_agent_tokens,
)
from app.session_store import CallSession, SessionStore


def test_settings_resolved_llm_backend_priority() -> None:
    assert Settings(llm_provider="auto").resolved_llm_backend() == "deterministic"
    assert Settings(llm_provider="auto", gemini_api_key="g-key").resolved_llm_backend() == "gemini"
    assert Settings(llm_provider="auto", openai_api_key="o-key").resolved_llm_backend() == "openai"
    assert (
        Settings(llm_provider="auto", anthropic_api_key="a-key").resolved_llm_backend()
        == "anthropic"
    )
    assert (
        Settings(
            llm_provider="openai", gemini_api_key="g-key", openai_api_key="o-key"
        ).resolved_llm_backend()
        == "openai"
    )
    assert (
        Settings(llm_provider="deterministic", gemini_api_key="g-key").resolved_llm_backend()
        == "deterministic"
    )


def test_settings_from_env_parses_booleans_and_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TWILIO_AUTH_TOKEN", "tok_abc")
    monkeypatch.delenv("TWILIO_VALIDATE_SIGNATURE", raising=False)
    monkeypatch.setenv("PUBLIC_BASE_URL", "https://voice.acme.de/")
    monkeypatch.setenv("TOKEN_STREAM_DELAY_MS", "15")

    cfg = Settings.from_env()
    assert cfg.twilio_auth_token == "tok_abc"
    assert cfg.twilio_validate_signature is True
    assert cfg.public_base_url == "https://voice.acme.de"
    assert cfg.token_stream_delay_ms == 15


def test_chunk_for_voice_streaming_preserves_exact_text() -> None:
    sample = "Classified as P1-CRITICAL affecting payments.core.internal with DORA four-hour countdown."
    chunks = _chunk_for_voice_streaming(sample)
    assert len(chunks) >= 3
    assert "".join(chunks) == sample
    assert _chunk_for_voice_streaming("") == []


def test_stream_agent_tokens_falls_back_cleanly_if_live_llm_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _broken_gemini(*args, **kwargs):
        raise RuntimeError("Simulated upstream 503")
        yield ""  # pragma: no cover

    monkeypatch.setattr("app.llm_providers._stream_gemini", _broken_gemini)

    cfg = Settings(llm_provider="gemini", gemini_api_key="fake-key", token_stream_delay_ms=0)
    session = CallSession(call_sid="CA_FB_1", session_id="VX_FB_1")
    session.add_transcript("caller", "payments.core.internal outage affecting 10,000 users")
    tools = execute_turn_tools(session, "payments.core.internal outage affecting 10,000 users")

    async def _collect() -> str:
        tokens = []
        async for tok in stream_agent_tokens(cfg, session, "payments.core.internal outage", tools):
            tokens.append(tok)
        return "".join(tokens)

    reply = asyncio.run(_collect())
    assert "P1-CRITICAL" in reply
    assert "INC-" in reply


def test_deterministic_response_exploratory_turn_prompts_for_system() -> None:
    session = CallSession(call_sid="CA_EXP_1", session_id="VX_EXP_1")
    tools = execute_turn_tools(session, "Hello we have a problem right now")
    reply = compose_deterministic_response(session, "Hello we have a problem right now", tools)
    assert "Which exact service" in reply


def test_deterministic_response_readback_without_ticket() -> None:
    session = CallSession(call_sid="CA_RB_0", session_id="VX_RB_0")
    reply = compose_deterministic_response(session, "what is the ticket number", [])
    assert "No ticket is locked yet" in reply


def test_session_store_aggregate_metrics() -> None:
    store = SessionStore()

    async def _populate() -> None:
        s1 = await store.create_or_get("CA_M1", "VX_M1")
        s1.incident.severity = "P1-CRITICAL"
        s1.incident.dora_major_incident = True
        s1.ttfb_samples_ms.extend([12.0, 18.0])
        s1.barge_in_cancel_samples_ms.append(1.5)
        s1.interrupt_events.append({"cancel_latency_ms": 1.5})
        s1.dtmf_events.append({"digit": "1"})

        s2 = await store.create_or_get("CA_M2", "VX_M2")
        s2.status = "ended"
        s2.ttfb_samples_ms.append(30.0)

    asyncio.run(_populate())
    metrics = store.aggregate_metrics()
    assert metrics["total_calls"] == 2
    assert metrics["active_calls"] == 1
    assert metrics["p1_incidents"] == 1
    assert metrics["dora_flagged"] == 1
    assert metrics["total_barge_ins"] == 1
    assert metrics["total_dtmf"] == 1
    assert metrics["mean_ttfb_ms"] == 20.0
    assert metrics["mean_barge_in_cancel_ms"] == 1.5

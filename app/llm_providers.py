"""Pluggable streaming LLM backends (Gemini, OpenAI, Anthropic) + Deterministic Zero-Key Engine."""

from __future__ import annotations

import asyncio
import json
import re
from collections.abc import AsyncIterator
from typing import Any

import httpx

from app.config import Settings
from app.incident_engine import (
    check_service_status,
    classify_incident,
    create_incident_ticket,
)
from app.session_store import CallSession


SYSTEM_PROMPT = (
    "You are IncidentRelay, a concise 24/7 IT Crisis Operations & DORA/NIS2 Voice AI Commander "
    "running over Twilio ConversationRelay. Keep every spoken response under 45 words, clear, "
    "calm, and phone-friendly (no markdown, no bullet lists, no emojis). Always confirm severity, "
    "affected systems, DORA Art. 19 4-hour reporting status when applicable, and read back the "
    "incident ticket ID clearly."
)


def _chunk_for_voice_streaming(text: str) -> list[str]:
    """Split text into natural low-latency speech token chunks (2-4 words each)."""
    words = text.split()
    if not words:
        return []
    chunks: list[str] = []
    step = 3
    for idx in range(0, len(words), step):
        piece = " ".join(words[idx : idx + step])
        if idx + step < len(words):
            piece += " "
        chunks.append(piece)
    return chunks


def execute_turn_tools(
    session: CallSession,
    caller_text: str,
    dtmf_digit: str | None = None,
) -> list[dict[str, Any]]:
    """Run deterministic mid-call tools (classify, telemetry probe, ticket creation)."""
    results: list[dict[str, Any]] = []

    classification = classify_incident(session.incident, caller_text, dtmf_digit=dtmf_digit)
    results.append(classification)
    session.tool_calls.append(classification)

    # Probe telemetry for newly mentioned or primary affected systems
    probed_already = {
        tc.get("service")
        for tc in session.tool_calls
        if tc.get("tool") == "check_service_status"
    }
    for system_name in session.incident.affected_systems:
        if system_name not in probed_already:
            probe = check_service_status(system_name, allow_dns_probe=False)
            results.append(probe)
            session.tool_calls.append(probe)
            probed_already.add(system_name)

    # Create or refresh incident ticket when caller reports concrete impact, confirms, or uses DTMF
    lower = caller_text.lower()
    should_ticket = (
        session.incident.ticket_id is None
        and (
            session.incident.severity in {"P1-CRITICAL", "P2-HIGH"}
            or dtmf_digit in {"1", "2", "3"}
            or any(
                kw in lower
                for kw in ("ticket", "page", "escalate", "confirm", "create", "open", "log")
            )
            or (bool(session.incident.affected_systems) and len(session.transcript) >= 2)
        )
    )
    if should_ticket:
        ticket_result = create_incident_ticket(session.incident, session.transcript)
        results.append(ticket_result)
        session.tool_calls.append(ticket_result)

    return results


def compose_deterministic_response(
    session: CallSession,
    caller_text: str,
    tool_results: list[dict[str, Any]],
) -> str:
    """Produce a crisp, context-aware, voice-optimized response with zero API keys."""
    lower = caller_text.lower()
    inc = session.incident

    # Check if caller explicitly asked for readback / status / repeat
    if any(kw in lower for kw in ("repeat", "readback", "ticket number", "what is the ticket")):
        if inc.ticket_id:
            code = " ".join(inc.ticket_id.split("-")[-1])
            dora_note = (
                " DORA Article 19 four-hour regulatory notification clock is active."
                if inc.dora_major_incident
                else ""
            )
            return (
                f"Repeating confirmed ticket {inc.ticket_id}, code {code}, "
                f"severity {inc.severity}.{dora_note} "
                "Press 9 at any time for immediate live commander transfer."
            )
        return (
            "No ticket is locked yet. Tell me which production system is affected "
            "and how many users are impacted so I can open and page it immediately."
        )

    # Check if caller gave an update after ticket already exists
    status_probes = [r for r in tool_results if r.get("tool") == "check_service_status"]
    ticket_created = next(
        (r for r in tool_results if r.get("tool") == "create_incident_ticket"), None
    )

    parts: list[str] = []

    if ticket_created:
        systems_phrase = (
            ", ".join(inc.affected_systems)
            if inc.affected_systems
            else "the reported production service"
        )
        parts.append(
            f"Classified as {inc.severity} affecting {systems_phrase}."
        )
        if status_probes:
            p = status_probes[0]
            if p.get("error_rate_pct") is not None:
                parts.append(
                    f"Live telemetry confirms {p['service']} at {p['status']} "
                    f"with {p['error_rate_pct']} percent errors."
                )
        if inc.dora_major_incident:
            parts.append(
                "DORA Article 19 major incident triggered; four-hour initial regulator countdown started."
            )
        parts.append(
            f"Opened ticket {ticket_created['ticket_id']}, code {ticket_created['voice_readback_code']}, "
            f"and paged {ticket_created['pager_target']}."
        )
        parts.append("Press 9 for live commander handoff, or state any further impact.")
        return " ".join(parts)

    if inc.ticket_id:
        if status_probes:
            p = status_probes[0]
            parts.append(
                f"Updated ticket {inc.ticket_id} with {p['service']} telemetry status {p['status']}."
            )
        else:
            parts.append(
                f"Logged your update into ticket {inc.ticket_id} at severity {inc.severity}."
            )
        if inc.dora_major_incident:
            parts.append("DORA four-hour timer and SHA-256 call digest remain synchronized.")
        parts.append("Anything else to add, or press 9 to transfer to the on-call commander?")
        return " ".join(parts)

    # First exploratory turn with low/unclear info
    if not inc.affected_systems:
        return (
            "Copy that. Which exact service or domain is impacted, "
            "and is there any sign of unauthorized access or customer-facing outage? "
            "You can also press 1 for security breach or 2 for production outage."
        )

    systems_phrase = ", ".join(inc.affected_systems)
    return (
        f"I see {systems_phrase} at {inc.severity}. "
        "Approximately how many customers or transactions are affected so I can finalize DORA classification and page the right squad?"
    )


async def _stream_gemini(
    settings: Settings,
    messages: list[dict[str, str]],
    tool_context: str,
) -> AsyncIterator[str]:
    url = (
        f"https://generativelanguage.googleapis.com/v1beta/models/"
        f"{settings.gemini_model}:streamGenerateContent?alt=sse&key={settings.gemini_api_key}"
    )
    contents = [
        {
            "role": "model" if m["role"] == "assistant" else "user",
            "parts": [{"text": m["text"]}],
        }
        for m in messages[-10:]
    ]
    payload = {
        "systemInstruction": {
            "parts": [{"text": f"{SYSTEM_PROMPT}\nLive tool context: {tool_context}"}]
        },
        "contents": contents,
        "generationConfig": {"temperature": 0.2, "maxOutputTokens": 140},
    }
    async with httpx.AsyncClient(timeout=settings.llm_timeout_seconds) as client:
        async with client.stream("POST", url, json=payload) as resp:
            resp.raise_for_status()
            async for line in resp.aiter_lines():
                if not line.startswith("data: "):
                    continue
                data_str = line[6:].strip()
                if not data_str or data_str == "[DONE]":
                    continue
                chunk = json.loads(data_str)
                for cand in chunk.get("candidates", []):
                    for part in cand.get("content", {}).get("parts", []):
                        text = part.get("text", "")
                        if text:
                            yield text


async def _stream_openai(
    settings: Settings,
    messages: list[dict[str, str]],
    tool_context: str,
) -> AsyncIterator[str]:
    url = "https://api.openai.com/v1/chat/completions"
    headers = {"Authorization": f"Bearer {settings.openai_api_key}"}
    chat_messages = [
        {"role": "system", "content": f"{SYSTEM_PROMPT}\nLive tool context: {tool_context}"}
    ]
    for m in messages[-10:]:
        role = "assistant" if m["role"] == "assistant" else "user"
        chat_messages.append({"role": role, "content": m["text"]})

    payload = {
        "model": settings.openai_model,
        "messages": chat_messages,
        "temperature": 0.2,
        "max_tokens": 140,
        "stream": True,
    }
    async with httpx.AsyncClient(timeout=settings.llm_timeout_seconds) as client:
        async with client.stream("POST", url, headers=headers, json=payload) as resp:
            resp.raise_for_status()
            async for line in resp.aiter_lines():
                if not line.startswith("data: "):
                    continue
                data_str = line[6:].strip()
                if not data_str or data_str == "[DONE]":
                    continue
                chunk = json.loads(data_str)
                delta = chunk.get("choices", [{}])[0].get("delta", {}).get("content", "")
                if delta:
                    yield delta


async def _stream_anthropic(
    settings: Settings,
    messages: list[dict[str, str]],
    tool_context: str,
) -> AsyncIterator[str]:
    url = "https://api.anthropic.com/v1/messages"
    headers = {
        "x-api-key": settings.anthropic_api_key,
        "anthropic-version": "2023-06-01",
        "content-type": "application/json",
    }
    anthro_msgs = [
        {
            "role": "assistant" if m["role"] == "assistant" else "user",
            "content": m["text"],
        }
        for m in messages[-10:]
    ]
    payload = {
        "model": settings.anthropic_model,
        "system": f"{SYSTEM_PROMPT}\nLive tool context: {tool_context}",
        "messages": anthro_msgs,
        "max_tokens": 140,
        "temperature": 0.2,
        "stream": True,
    }
    async with httpx.AsyncClient(timeout=settings.llm_timeout_seconds) as client:
        async with client.stream("POST", url, headers=headers, json=payload) as resp:
            resp.raise_for_status()
            async for line in resp.aiter_lines():
                if not line.startswith("data: "):
                    continue
                data_str = line[6:].strip()
                if not data_str:
                    continue
                event = json.loads(data_str)
                if event.get("type") == "content_block_delta":
                    text = event.get("delta", {}).get("text", "")
                    if text:
                        yield text


async def stream_agent_tokens(
    settings: Settings,
    session: CallSession,
    caller_text: str,
    tool_results: list[dict[str, Any]],
) -> AsyncIterator[str]:
    """Stream response tokens from active LLM backend, seamlessly falling back to deterministic."""
    backend = settings.resolved_llm_backend()
    tool_context = json.dumps(tool_results, ensure_ascii=False)

    if backend in {"gemini", "openai", "anthropic"}:
        yielded_any = False
        try:
            if backend == "gemini":
                gen = _stream_gemini(settings, session.transcript, tool_context)
            elif backend == "openai":
                gen = _stream_openai(settings, session.transcript, tool_context)
            else:
                gen = _stream_anthropic(settings, session.transcript, tool_context)

            async for raw_token in gen:
                clean = re.sub(r"[*`#_]+", "", raw_token)
                if clean:
                    yielded_any = True
                    yield clean
            if yielded_any:
                return
        except asyncio.CancelledError:
            # Propagate immediate barge-in cancellation without swallowing!
            raise
        except Exception:
            # Never drop a live crisis phone call on external LLM error; fall back cleanly.
            if yielded_any:
                return

    # Deterministic Zero-Key Engine (chunked token streaming for real-time TTS & barge-in tests)
    response_text = compose_deterministic_response(session, caller_text, tool_results)
    delay_s = settings.token_stream_delay_ms / 1000.0
    for chunk in _chunk_for_voice_streaming(response_text):
        yield chunk
        if delay_s > 0:
            await asyncio.sleep(delay_s)

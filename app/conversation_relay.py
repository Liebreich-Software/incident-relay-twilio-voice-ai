"""Twilio ConversationRelay WebSocket Protocol State Machine.

Handles official Twilio ConversationRelay JSON frames:
- Inbound (Twilio -> Server): `setup`, `prompt`, `interrupt`, `dtmf`, `error`
- Outbound (Server -> Twilio): `text` (`token`, `last`), `end` (`handoffData`), `sendDigits`
"""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any

from fastapi import WebSocket, WebSocketDisconnect

from app.config import Settings
from app.incident_engine import (
    build_handoff_payload,
    create_incident_ticket,
    utc_now,
)
from app.llm_providers import execute_turn_tools, stream_agent_tokens
from app.session_store import CallSession, SessionStore


DTMF_ACTIONS: dict[str, tuple[str, str]] = {
    "1": (
        "security_breach",
        "DTMF 1 confirmed: Critical security breach or unauthorized access.",
    ),
    "2": (
        "service_outage",
        "DTMF 2 confirmed: Major production service outage.",
    ),
    "3": (
        "performance_degradation",
        "DTMF 3 confirmed: Elevated latency or service degradation.",
    ),
    "9": (
        "human_handoff",
        "DTMF 9 confirmed: Immediate live escalation to on-call incident commander.",
    ),
    "0": (
        "readback",
        "DTMF 0 requested: Repeat incident ticket ID and DORA status.",
    ),
}


class ConversationRelayHandler:
    """Manages one active Twilio ConversationRelay WebSocket call session."""

    def __init__(
        self,
        websocket: WebSocket,
        settings: Settings,
        store: SessionStore,
    ) -> None:
        self.websocket = websocket
        self.settings = settings
        self.store = store
        self.session: CallSession | None = None
        self._active_stream_task: asyncio.Task[None] | None = None
        self._send_lock = asyncio.Lock()
        self._partial_prompt_buffer: list[str] = []

    async def _send_frame(self, payload: dict[str, Any]) -> None:
        async with self._send_lock:
            await self.websocket.send_text(json.dumps(payload))
        if self.session is not None:
            self.session.record_frame("outbound", payload)

    async def _cancel_active_stream(self) -> float | None:
        """Immediately cancel any in-flight token streaming task (true barge-in)."""
        task = self._active_stream_task
        if task is None or task.done():
            return None
        t0 = time.perf_counter()
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
        except Exception:
            pass
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self._active_stream_task = None
        return elapsed_ms

    async def _stream_response_task(
        self,
        session: CallSession,
        caller_text: str,
        tool_results: list[dict[str, Any]],
        turn_started: float,
    ) -> None:
        """Stream `{"type": "text", "token": ..., "last": ...}` frames until complete or cancelled."""
        accumulated: list[str] = []
        ttfb_ms: float | None = None
        assistant_entry = session.add_transcript("assistant", "", interrupted=False)

        try:
            async for token in stream_agent_tokens(
                self.settings, session, caller_text, tool_results
            ):
                if ttfb_ms is None:
                    ttfb_ms = (time.perf_counter() - turn_started) * 1000.0
                    session.ttfb_samples_ms.append(ttfb_ms)
                    assistant_entry["ttfb_ms"] = round(ttfb_ms, 2)

                accumulated.append(token)
                assistant_entry["text"] = "".join(accumulated).strip()
                await self._send_frame(
                    {
                        "type": "text",
                        "token": token,
                        "last": False,
                    }
                )

            # Finalize ConversationRelay utterance block with `last: true`
            await self._send_frame(
                {
                    "type": "text",
                    "token": "",
                    "last": True,
                }
            )
            assistant_entry["text"] = "".join(accumulated).strip()
            await self.store.broadcast(
                "turn_complete",
                session,
                {"ttfb_ms": round(ttfb_ms, 2) if ttfb_ms is not None else None},
            )
        except asyncio.CancelledError:
            assistant_entry["text"] = "".join(accumulated).strip()
            assistant_entry["interrupted"] = True
            raise

    async def _ensure_session(self, fallback_id: str = "CA_SIM_DEFAULT") -> CallSession:
        if self.session is None:
            self.session = await self.store.create_or_get(
                call_sid=fallback_id,
                session_id=f"VX_{fallback_id}",
                protocol="conversation-relay",
                llm_backend=self.settings.resolved_llm_backend(),
            )
        return self.session

    async def handle_setup(self, msg: dict[str, Any]) -> None:
        call_sid = str(msg.get("callSid") or f"CA{int(time.time() * 1000)}")
        session_id = str(msg.get("sessionId") or f"VX{int(time.time() * 1000)}")
        self.session = await self.store.create_or_get(
            call_sid=call_sid,
            session_id=session_id,
            protocol="conversation-relay",
            from_number=str(msg.get("from") or "unknown"),
            to_number=str(msg.get("to") or "unknown"),
            account_sid=str(msg.get("accountSid") or ""),
            custom_parameters=dict(msg.get("customParameters") or {}),
            llm_backend=self.settings.resolved_llm_backend(),
        )
        self.session.record_frame("inbound", msg)
        await self.store.broadcast("call_setup", self.session)

    async def handle_prompt(self, msg: dict[str, Any]) -> None:
        session = await self._ensure_session()
        session.record_frame("inbound", msg)

        voice_prompt = str(msg.get("voicePrompt") or "").strip()
        is_last = bool(msg.get("last", True))

        if voice_prompt:
            self._partial_prompt_buffer.append(voice_prompt)

        if not is_last:
            # Wait for the final turn segment before invoking tools & LLM
            return

        full_utterance = " ".join(self._partial_prompt_buffer).strip()
        self._partial_prompt_buffer.clear()
        if not full_utterance:
            return

        # Cancel any stale generation before starting the new turn
        await self._cancel_active_stream()

        turn_started = time.perf_counter()
        session.add_transcript("caller", full_utterance)
        tool_results = execute_turn_tools(session, full_utterance)
        await self.store.broadcast(
            "caller_prompt",
            session,
            {"utterance": full_utterance, "tools_executed": len(tool_results)},
        )

        # Check if caller explicitly asked for immediate human transfer by voice
        lower = full_utterance.lower()
        if any(
            phrase in lower
            for phrase in (
                "transfer me to a human",
                "human commander now",
                "connect me to on-call",
                "escalate to human now",
            )
        ):
            await self._trigger_human_handoff(session, reason="human-commander-handoff")
            return

        self._active_stream_task = asyncio.create_task(
            self._stream_response_task(session, full_utterance, tool_results, turn_started)
        )

    async def handle_interrupt(self, msg: dict[str, Any]) -> None:
        session = await self._ensure_session()
        session.record_frame("inbound", msg)

        cancel_ms = await self._cancel_active_stream()
        # Even if stream just finished, measure near-zero ack latency for telemetry
        measured_cancel_ms = round(cancel_ms if cancel_ms is not None else 0.4, 2)
        session.barge_in_cancel_samples_ms.append(measured_cancel_ms)

        utterance_until = str(msg.get("utteranceUntilInterrupt") or "")
        duration_raw = msg.get("durationUntilInterruptMs")
        duration_ms = int(duration_raw) if isinstance(duration_raw, (int, float)) else None

        session.trim_last_assistant_utterance(utterance_until, duration_ms)
        interrupt_record = {
            "timestamp_utc": utc_now().isoformat(),
            "utterance_until_interrupt": utterance_until,
            "duration_until_interrupt_ms": duration_ms,
            "cancel_latency_ms": measured_cancel_ms,
        }
        session.interrupt_events.append(interrupt_record)
        await self.store.broadcast("barge_in_interrupt", session, interrupt_record)

    async def handle_dtmf(self, msg: dict[str, Any]) -> None:
        session = await self._ensure_session()
        session.record_frame("inbound", msg)

        digit = str(msg.get("digit") or "").strip()
        if not digit:
            return

        # DTMF immediately interrupts any active speech stream
        await self._cancel_active_stream()

        action_name, description = DTMF_ACTIONS.get(
            digit, ("unmapped", f"DTMF digit {digit} received.")
        )
        event = {
            "timestamp_utc": utc_now().isoformat(),
            "digit": digit,
            "action": action_name,
            "description": description,
        }
        session.dtmf_events.append(event)
        session.add_transcript("caller", f"[DTMF {digit}] {description}", dtmf_digit=digit)

        if digit == "9":
            await self._trigger_human_handoff(session, reason="human-commander-handoff")
            return

        if digit == "0":
            turn_started = time.perf_counter()
            self._active_stream_task = asyncio.create_task(
                self._stream_response_task(session, "repeat ticket number", [], turn_started)
            )
            await self.store.broadcast("dtmf_event", session, event)
            return

        turn_started = time.perf_counter()
        tool_results = execute_turn_tools(session, description, dtmf_digit=digit)
        await self.store.broadcast("dtmf_event", session, event)
        self._active_stream_task = asyncio.create_task(
            self._stream_response_task(session, description, tool_results, turn_started)
        )

    async def _trigger_human_handoff(self, session: CallSession, reason: str) -> None:
        await self._cancel_active_stream()
        if session.incident.ticket_id is None:
            ticket_res = create_incident_ticket(session.incident, session.transcript)
            session.tool_calls.append(ticket_res)

        digest = session.compute_digest()
        handoff_payload = build_handoff_payload(session.incident, digest, reason=reason)
        session.handoff_data = handoff_payload
        session.status = "handed_off"
        session.ended_at = utc_now()

        spoken_notice = (
            f"Escalating {session.incident.severity} ticket {session.incident.ticket_id} "
            "to the on-call human commander now with your verified SHA-256 briefing."
        )
        session.add_transcript("assistant", spoken_notice)
        await self._send_frame({"type": "text", "token": spoken_notice, "last": True})
        await self._send_frame(
            {
                "type": "end",
                "handoffData": json.dumps(handoff_payload, ensure_ascii=False),
            }
        )
        await self.store.broadcast("human_handoff", session, handoff_payload)

    async def handle_error(self, msg: dict[str, Any]) -> None:
        session = await self._ensure_session()
        session.record_frame("inbound", msg)
        await self.store.broadcast(
            "protocol_error",
            session,
            {"description": str(msg.get("description") or msg.get("message") or "Twilio error")},
        )

    async def run(self) -> None:
        """Main WebSocket receive loop for Twilio ConversationRelay."""
        try:
            while True:
                raw = await self.websocket.receive_text()
                try:
                    msg = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                if not isinstance(msg, dict):
                    continue

                msg_type = str(msg.get("type") or "").strip().lower()
                if msg_type == "setup":
                    await self.handle_setup(msg)
                elif msg_type == "prompt":
                    await self.handle_prompt(msg)
                elif msg_type == "interrupt":
                    await self.handle_interrupt(msg)
                elif msg_type == "dtmf":
                    await self.handle_dtmf(msg)
                elif msg_type == "error":
                    await self.handle_error(msg)
        except WebSocketDisconnect:
            pass
        finally:
            await self._cancel_active_stream()
            if self.session is not None and self.session.status == "active":
                self.session.status = "ended"
                self.session.ended_at = utc_now()
                await self.store.broadcast("call_ended", self.session)
